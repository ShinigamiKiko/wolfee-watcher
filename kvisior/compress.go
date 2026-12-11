package main

import (
	"github.com/klauspost/compress/gzhttp"
	"net/http"
	"strings"
)

func compressResponses(next http.Handler) http.Handler {
	zipped := gzhttp.GzipHandler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if r.Method != http.MethodGet || r.Header.Get("Upgrade") != "" || strings.Contains(p, "/stream") || strings.HasPrefix(p, "/sensor/api/forensic/tar/") || p == "/sensor/api/snapshot" || strings.HasPrefix(p, "/auth/") || strings.HasPrefix(p, "/internal/") {
			next.ServeHTTP(w, r)
			return
		}
		zipped.ServeHTTP(w, r)
	})
}
