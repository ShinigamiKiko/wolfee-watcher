package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestUIAssetDelivery(t *testing.T) {
	const asset = "assets/index-DhyvfEIR.js"
	plain := strings.Repeat("console.log('cached');\n", 50)
	var packed bytes.Buffer
	gz := gzip.NewWriter(&packed)
	_, _ = io.WriteString(gz, plain)
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	h := serveUI(fstest.MapFS{
		"index.html":       {Data: []byte("<html>entry</html>")},
		asset:              {Data: []byte(plain)},
		asset + ".gz":      {Data: packed.Bytes()},
		"assets/extra.css": {Data: []byte("body{}")},
	})
	get := func(method, path, enc, tag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		if enc != "" {
			r.Header.Set("Accept-Encoding", enc)
		}
		if tag != "" {
			r.Header.Set("If-None-Match", tag)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		accept, encoding string
		status           int
	}{
		{"", "", 200}, {"br, gzip", "gzip", 200}, {"gzip;q=0, *;q=1", "", 200},
		{"gzip;q=0.2, identity;q=1", "", 200}, {"*", "gzip", 200}, {"*;q=0", "", 406},
	} {
		w := get("GET", "/"+asset, tc.accept, "")
		if w.Code != tc.status || w.Header().Get("Content-Encoding") != tc.encoding || w.Header().Get("Vary") != "Accept-Encoding" {
			t.Fatalf("%s: %d %v", tc.accept, w.Code, w.Header())
		}
		if tc.status != 200 {
			continue
		}
		if w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
			t.Fatal(w.Header())
		}
		if tc.encoding == "gzip" {
			if !bytes.Equal(w.Body.Bytes(), packed.Bytes()) {
				t.Fatal("incorrect gzip representation")
			}
		} else if w.Body.String() != plain {
			t.Fatal("incorrect identity representation")
		}
	}
	w := get("HEAD", "/"+asset, "gzip", "")
	if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") == "" {
		t.Fatal("gzip HEAD", w.Code, w.Header())
	}
	tag := w.Header().Get("ETag")
	if tag == "" || get("GET", "/"+asset, "gzip", tag).Code != http.StatusNotModified || get("GET", "/"+asset, "identity", tag).Code != http.StatusOK {
		t.Fatal("representation-specific validator")
	}
	for _, route := range []string{"/", "/forensics", "/login"} {
		w := get("GET", route, "gzip", "")
		if w.Code != 200 || w.Body.String() != "<html>entry</html>" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatal(route, w.Code, w.Header())
		}
	}
	for _, p := range []string{"/assets/missing-Abcdef12.js", "/" + asset + ".gz", "/assets/"} {
		w := get("GET", p, "gzip", "")
		if w.Code != 404 || strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
			t.Fatal(p, w.Code)
		}
	}
	w = get("GET", "/assets/extra.css", "gzip", "")
	if w.Code != 200 || w.Body.String() != "body{}" || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatal("unversioned CSS without sidecar", w.Code, w.Header())
	}
}
