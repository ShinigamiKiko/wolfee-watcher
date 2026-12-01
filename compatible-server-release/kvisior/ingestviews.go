package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/wolfee-watcher/kvisior/internal/store"
)

func journalEventsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", 405)
			return
		}
		if st == nil {
			http.Error(w, "persistent storage unavailable", 503)
			return
		}
		after, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		if r.URL.Query().Get("since") != "" && (err != nil || after < 0) {
			http.Error(w, "invalid cursor", 400)
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 200
		}
		events, err := st.EventsAfter(r.Context(), after, limit)
		if err != nil {
			http.Error(w, "journal unavailable", 503)
			return
		}
		type entry struct {
			ID   string          `json:"id"`
			Type string          `json:"type"`
			Data json.RawMessage `json:"data"`
		}
		items := make([]entry, 0, len(events))
		for _, ev := range events {
			items = append(items, entry{ID: strconv.FormatInt(ev.ID, 10), Type: ev.Event.Type, Data: ev.Event.Data})
			after = ev.ID
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"events": items, "lastId": strconv.FormatInt(after, 10)})
	}
}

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
		events, lastID, err := st.QueryAuditEventsSince(r.Context(), since, 200)
		if err != nil {
			http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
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
		ns, pod := parts[0], parts[1]
		entries, err := st.QueryForensicEvents(r.Context(), ns, pod)
		if err != nil {
			http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"ns":      ns,
			"pod":     pod,
			"count":   len(entries),
			"entries": entries,
		})
	}
}
