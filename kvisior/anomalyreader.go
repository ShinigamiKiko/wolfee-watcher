package main

import (
	"crypto/subtle"
	"github.com/wolfee-watcher/kvisior/internal/edgeproxy"
	"net/http"
	"strings"
)

func registerAnomalyReader(mux *http.ServeMux, fed *federation, detectors map[string]http.Handler, keys map[string]string) {
	const prefix = "/internal/cluster-anomaly"
	mux.HandleFunc(prefix+"/", func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Cluster-ID")
		key := keys[id]
		if r.TLS == nil || key == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method != "GET" || !edgeproxy.AnomalyReadPath(strings.TrimPrefix(r.URL.Path, prefix)) {
			http.NotFound(w, r)
			return
		}
		ep, err := fed.endpoint(r.Context(), id)
		if err != nil || !ep.enabled {
			http.Error(w, "cluster unavailable", http.StatusServiceUnavailable)
			return
		}
		http.StripPrefix(prefix, detectors[id]).ServeHTTP(w, r)
	})
}
