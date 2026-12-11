package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/store"
)

func forensicAnomalySummaryHandler(st *store.Store) http.HandlerFunc {
	var cache *summaryCache[store.AnomalySummary]
	if st != nil {
		cache = &summaryCache[store.AnomalySummary]{read: st.AnomalySummaries, ttl: 30 * time.Second}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		if st == nil {
			http.Error(w, "persistent storage unavailable", http.StatusServiceUnavailable)
			return
		}
		items, err := cache.Get(r.Context())
		if err != nil {
			http.Error(w, "anomaly summary unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"pods": items})
	}
}

func forensicAnomalyHistoryHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		if st == nil {
			http.Error(w, "persistent storage unavailable", http.StatusServiceUnavailable)
			return
		}
		q := r.URL.Query()
		ns, pod := q.Get("ns"), q.Get("pod")
		if ns == "" || pod == "" {
			http.Error(w, "ns and pod required", http.StatusBadRequest)
			return
		}
		from := time.Now().Add(-24 * time.Hour)
		if raw := q.Get("from"); raw != "" {
			parsed, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				http.Error(w, "invalid from timestamp", http.StatusBadRequest)
				return
			}
			from = parsed
		}
		var before int64
		if raw := q.Get("before"); raw != "" {
			parsed, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || parsed < 0 {
				http.Error(w, "invalid cursor", http.StatusBadRequest)
				return
			}
			before = parsed
		}
		limit := 100
		if raw := q.Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > 200 {
				http.Error(w, "invalid limit", http.StatusBadRequest)
				return
			}
			limit = parsed
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		events, next, err := st.AnomalyHistory(ctx, ns, pod, from, before, limit)
		if err != nil {
			http.Error(w, "anomaly history unavailable", http.StatusServiceUnavailable)
			return
		}
		nextCursor := ""
		if next > 0 {
			nextCursor = strconv.FormatInt(next, 10)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"events": events, "nextCursor": nextCursor})
	}
}
