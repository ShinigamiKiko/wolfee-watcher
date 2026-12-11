//go:build !intake

package main

import (
	"embed"
	"io/fs"
	"log"
	"net/http"
	"strings"
)

const intakeOnly = false

//go:embed all:dist
var uiFiles embed.FS

func registerStaticUI(mux *http.ServeMux) {
	distFS, err := fs.Sub(uiFiles, "dist")
	if err != nil {
		log.Fatalf("[kvisior] embed dist: %v", err)
	}
	fileServer := http.FileServer(http.FS(distFS))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		if path != "" {
			if _, err := fs.Stat(distFS, path); err == nil {
				if strings.HasPrefix(path, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store, no-cache")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'")
		w.Header().Set("X-Frame-Options", "sameorigin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		http.ServeFileFS(w, r, distFS, "index.html")
	})
}
