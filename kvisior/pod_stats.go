package main

import (
	"encoding/json"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"net/http"
	"time"
)

func podStatsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		ns, pod := q.Get("ns"), q.Get("pod")
		if ns == "" || pod == "" {
			http.Error(w, "ns and pod required", http.StatusBadRequest)
			return
		}
		if st == nil {
			http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
			return
		}
		since := time.Now().UTC().Add(-24 * time.Hour)
		from := since
		if raw := q.Get("from"); raw != "" {
			var err error
			from, err = time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				http.Error(w, "invalid from timestamp", http.StatusBadRequest)
				return
			}
			if from.Before(since) {
				from = since
			}
		}
		var uid *string
		if q.Has("podUID") {
			v := q.Get("podUID")
			uid = &v
		}
		items, err := st.Cluster(clusterctx.ForRead(r)).PodStats(r.Context(), ns, pod, from, uid, q.Get("containerID"))
		if err != nil {
			http.Error(w, "pod activity unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)
	}
}
