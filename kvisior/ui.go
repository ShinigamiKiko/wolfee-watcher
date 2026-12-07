package main

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
)

//go:embed all:dist
var uiFiles embed.FS

// Vite's default production filenames carry an eight-character content hash.
var fingerprintedAsset = regexp.MustCompile(`^assets/(?:[^/]+/)*[^/]+-[A-Za-z0-9_-]{8}\.[A-Za-z0-9]+$`)

func uiHandler() (http.Handler, error) {
	dist, err := fs.Sub(uiFiles, "dist")
	if err != nil {
		return nil, err
	}
	return serveUI(dist), nil
}

func serveUI(dist fs.FS) http.Handler {
	files := http.FileServer(http.FS(dist))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "assets" || strings.HasPrefix(name, "assets/") {
			info, err := fs.Stat(dist, name)
			if err != nil || !info.Mode().IsRegular() || strings.HasSuffix(name, ".gz") {
				w.Header().Set("Cache-Control", "no-store")
				http.NotFound(w, r)
				return
			}
			serveUIAsset(w, r, dist, name)
			return
		}
		if name != "" && name != "index.html" {
			if info, err := fs.Stat(dist, name); err == nil && info.Mode().IsRegular() {
				files.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store, no-cache")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'")
		w.Header().Set("X-Frame-Options", "sameorigin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		http.ServeFileFS(w, r, dist, "index.html")
	})
}

func serveUIAsset(w http.ResponseWriter, r *http.Request, dist fs.FS, name string) {
	ext := path.Ext(name)
	file := name
	if ext == ".js" || ext == ".css" {
		w.Header().Add("Vary", "Accept-Encoding")
		sidecar, err := fs.Stat(dist, name+".gz")
		coding := uiEncoding(strings.Join(r.Header.Values("Accept-Encoding"), ","), err == nil && sidecar.Mode().IsRegular())
		switch coding {
		case "":
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "no acceptable encoding", http.StatusNotAcceptable)
			return
		case "gzip":
			file += ".gz"
			w.Header().Set("Content-Encoding", coding)
			w.Header().Set("Content-Type", mime.TypeByExtension(ext))
			// ServeContent omits the length when Content-Encoding is set.
			w.Header().Set("Content-Length", strconv.FormatInt(sidecar.Size(), 10))
		}
	}
	if fingerprintedAsset.MatchString(name) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("ETag", "W/"+strconv.Quote(path.Base(file)))
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeFileFS(w, r, dist, file)
}

// Prefer gzip when offered unless the client explicitly prefers identity.
func uiEncoding(header string, hasGzip bool) string {
	gzip, identity, wildcard := -1.0, -1.0, -1.0
	for _, item := range strings.Split(header, ",") {
		name, params, err := mime.ParseMediaType(item)
		if err != nil {
			continue
		}
		q := 1.0
		if value, ok := params["q"]; ok {
			q, err = strconv.ParseFloat(value, 64)
			if err != nil || !(q >= 0 && q <= 1) {
				q = 0
			}
		}
		switch name {
		case "gzip":
			gzip = q
		case "identity":
			identity = q
		case "*":
			wildcard = q
		}
	}
	if gzip < 0 {
		gzip = wildcard
	}
	if hasGzip && gzip > 0 && gzip >= identity {
		return "gzip"
	}
	if identity == 0 || (identity < 0 && wildcard == 0) {
		return ""
	}
	return "identity"
}
