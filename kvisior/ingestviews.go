package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func auditEventsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		since := r.URL.Query().Get("since")
		if since == "" {
			since = "0"
		}
		events, lastID, err := st.Cluster(clusterctx.ForRead(r)).QueryAuditEventsSince(r.Context(), since, 200)
		if err != nil {
			http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"events": events,
			"lastId": lastID,
		})
	}
}

func forensicDiffHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/sensor/api/forensic/diff/"), "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			http.Error(w, `{"error":"use /sensor/api/forensic/diff/{ns}/{pod}"}`, http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		ns, pod := parts[0], parts[1]
		var entries []store.ForensicEntry
		var err error
		var next string
		q := r.URL.Query()
		if q.Has("limit") || q.Has("after") {
			limit := 500
			var after int64
			if q.Has("limit") {
				limit, err = strconv.Atoi(q.Get("limit"))
			}
			if err == nil && q.Has("after") {
				after, err = strconv.ParseInt(q.Get("after"), 10, 64)
			}
			if err != nil || limit < 1 || limit > 500 || after < 0 {
				http.Error(w, "invalid pagination", 400)
				return
			}
			entries, next, err = st.Cluster(clusterctx.ForRead(r)).ForensicPage(ctx, ns, pod, after, limit)
		} else {
			entries, err = st.Cluster(clusterctx.ForRead(r)).QueryForensicEvents(ctx, ns, pod)
		}
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				http.Error(w, "FS Diff query timed out", http.StatusGatewayTimeout)
				return
			}
			http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"ns":        ns,
			"pod":       pod,
			"count":     len(entries),
			"nextAfter": next,
			"entries":   entries,
		})
	}
}
