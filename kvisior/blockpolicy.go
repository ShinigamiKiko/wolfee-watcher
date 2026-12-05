package main

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/wolfee-watcher/kvisior/internal/blockpolicy"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func registerBlockPolicies(mux *http.ServeMux, st *store.Store, authed func(http.Handler) http.Handler, fed *federation) {
	api := blockpolicy.InCluster()
	local := func(h http.Handler) http.Handler {
		return authed(mutationsRequireAdmin(fed.route(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if clusterctx.Hub() || clusterctx.ForRead(r) != clusterctx.Local() {
				http.Error(w, "selected edge unavailable", http.StatusBadGateway)
				return
			}
			h.ServeHTTP(w, r)
		}))))
	}
	mux.Handle(blockpolicy.Path, local(api))
	mux.Handle(blockpolicy.Path+"/", local(api))
	mux.Handle("GET "+blockpolicy.Path+"/summary", local(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, "audit storage unavailable", http.StatusServiceUnavailable)
			return
		}
		summary, err := st.Cluster(clusterctx.Local()).PolicyActivitySummary(r.Context())
		if err != nil {
			http.Error(w, "audit storage unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(summary)
	})))
	mux.Handle(blockpolicy.Path+"/activity", local(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		if st == nil {
			http.Error(w, "audit storage unavailable", 503)
			return
		}
		q := r.URL.Query()
		var before int64
		var err error
		if raw := q.Get("before"); raw != "" {
			before, err = strconv.ParseInt(raw, 10, 64)
			if err != nil || before < 0 {
				http.Error(w, "invalid cursor", 400)
				return
			}
		}
		page, err := st.Cluster(clusterctx.Local()).PolicyActivity(r.Context(), q.Get("policy"), q.Get("alerts") == "true", before)
		if err != nil {
			http.Error(w, "audit storage unavailable", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(page)
	})))
}
