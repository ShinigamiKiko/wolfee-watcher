package main

import (
	"encoding/json"
	"net/http"
	"path"
	"strconv"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/blockpolicy"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func blockPolicySource(nodes []store.AuditLogNode, now time.Time) string {
	var reading, missing, uncertain int
	for _, n := range nodes {
		detected := n.APIServer && n.DetectedAt != nil && now.Sub(*n.DetectedAt) <= 2*time.Minute
		reported := n.TailSeenAt != nil && now.Sub(*n.TailSeenAt) <= store.AuditLogTailFresh
		switch {
		case detected && !n.AuditEnabled:
			missing++
		case reported && n.TailState == "no-file":
			missing++
		case reported && detected && n.DetectedPath != "" && path.Clean(n.TailPath) != path.Clean(n.DetectedPath):
			uncertain++
		case reported && n.TailState == "reading":
			reading++
		case detected || (n.TailSeenAt != nil && now.Sub(*n.TailSeenAt) <= 24*time.Hour):
			uncertain++
		}
	}
	switch {
	case reading > 0 && missing+uncertain > 0:
		return "partial"
	case reading > 0:
		return "connected"
	case uncertain > 0:
		return "unconfirmed"
	default:
		return "disconnected"
	}
}

func registerBlockPolicies(mux *http.ServeMux, st *store.Store, authed func(http.Handler) http.Handler, fed *federation, clusters map[string]bool) {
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
	stored := func(h http.Handler) http.Handler { return authed(mutationsRequireAdmin(fed.queueRoute(clusters, h))) }
	mux.Handle("GET "+blockpolicy.Path+"/audit-source", stored(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if st == nil {
			http.Error(w, "audit status unavailable", http.StatusServiceUnavailable)
			return
		}
		nodes, err := st.Cluster(clusterctx.ForRead(r)).ListAuditLogNodes(r.Context())
		if err != nil {
			http.Error(w, "audit status unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"state": blockPolicySource(nodes, time.Now())})
	})))
	mux.Handle("GET "+blockpolicy.Path+"/summary", stored(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, "audit storage unavailable", http.StatusServiceUnavailable)
			return
		}
		summary, err := st.Cluster(clusterctx.ForRead(r)).PolicyActivitySummary(r.Context())
		if err != nil {
			http.Error(w, "audit storage unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(summary)
	})))
	mux.Handle(blockpolicy.Path+"/activity", stored(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		if st == nil {
			http.Error(w, "audit storage unavailable", http.StatusServiceUnavailable)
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
		limit := 100
		if raw := q.Get("limit"); raw != "" {
			limit, err = strconv.Atoi(raw)
			if err != nil || limit < 1 || limit > 150 {
				http.Error(w, "invalid page size", http.StatusBadRequest)
				return
			}
		}
		page, err := st.Cluster(clusterctx.ForRead(r)).PolicyActivity(r.Context(), q.Get("policy"), q.Get("alerts") == "true", before, limit)
		if err != nil {
			http.Error(w, "audit storage unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(page)
	})))
}
