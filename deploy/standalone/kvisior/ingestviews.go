package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/store"
)

func forensicSummaryHandler(cache *forensicSummaryCache) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", 405)
			return
		}
		if cache == nil {
			http.Error(w, "persistent storage unavailable", 503)
			return
		}
		items, err := cache.Get(r.Context())
		if err != nil {
			http.Error(w, "forensic history unavailable", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"pods": items})
	}
}

func recentAuditEventsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		if st == nil {
			http.Error(w, "persistent storage unavailable", http.StatusServiceUnavailable)
			return
		}
		events, err := st.RecentAuditEvents(r.Context(), 200)
		if err != nil {
			http.Error(w, "audit history unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"events": events})
	}
}

func auditHistoryHandler(st *store.Store) http.HandlerFunc {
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
		f := store.AuditHistoryFilter{Limit: 100, Action: strings.TrimSpace(q.Get("action")), User: strings.TrimSpace(q.Get("user")), Resource: strings.TrimSpace(q.Get("resource")), Namespace: strings.TrimSpace(q.Get("namespace")), Client: strings.TrimSpace(q.Get("client"))}
		for _, v := range []string{f.Action, f.User, f.Resource, f.Namespace, f.Client} {
			if len(v) > 256 {
				http.Error(w, "filter too long", 400)
				return
			}
		}
		if raw := q.Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 200 {
				http.Error(w, "invalid limit", 400)
				return
			}
			f.Limit = n
		}
		if raw := q.Get("before"); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n <= 0 {
				http.Error(w, "invalid cursor", 400)
				return
			}
			f.BeforeID = n
		}
		for _, item := range []struct {
			key    string
			target **time.Time
		}{{"from", &f.From}, {"to", &f.To}} {
			if raw := q.Get(item.key); raw != "" {
				t, err := time.Parse(time.RFC3339Nano, raw)
				if err != nil {
					http.Error(w, "invalid "+item.key+" timestamp", 400)
					return
				}
				*item.target = &t
			}
		}
		if f.From != nil && f.To != nil && !f.From.Before(*f.To) {
			http.Error(w, "invalid time range", 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		events, next, err := st.AuditHistory(ctx, f)
		if err != nil {
			http.Error(w, "audit history unavailable", 503)
			return
		}
		cursor := ""
		if next > 0 {
			cursor = strconv.FormatInt(next, 10)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"events": events, "nextCursor": cursor})
	}
}

func forensicEventsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", 405)
			return
		}
		if st == nil {
			http.Error(w, "persistent storage unavailable", 503)
			return
		}
		ns, pod := r.URL.Query().Get("ns"), r.URL.Query().Get("pod")
		if ns == "" || pod == "" {
			http.Error(w, "ns and pod required", 400)
			return
		}
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 500 {
				http.Error(w, "invalid limit", 400)
				return
			}
			limit = n
		}
		var podUID *string
		if _, ok := r.URL.Query()["podUID"]; ok {
			uid := r.URL.Query().Get("podUID")
			podUID = &uid
		}
		// Historical observations remain visible after a watch is removed.
		filter := store.ForensicEventFilter{
			Namespace: ns, Pod: pod, PodUID: podUID, Cursor: r.URL.Query().Get("cursor"),
			Limit: limit, From: time.Now().Add(-24 * time.Hour),
		}
		if raw := r.URL.Query().Get("from"); raw != "" {
			from, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				http.Error(w, "invalid from timestamp", 400)
				return
			}
			filter.From = from
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		items, next, err := st.ForensicEventsFiltered(ctx, filter)
		if err != nil {
			if strings.Contains(err.Error(), "invalid cursor") {
				http.Error(w, "invalid cursor", 400)
			} else {
				http.Error(w, "forensic history unavailable", 503)
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"events": items, "nextCursor": next})
	}
}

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
			entries, next, err = st.ForensicPage(ctx, ns, pod, after, limit)
		} else {
			entries, err = st.QueryForensicEvents(ctx, ns, pod)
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
		json.NewEncoder(w).Encode(map[string]interface{}{
			"ns":        ns,
			"pod":       pod,
			"count":     len(entries),
			"nextAfter": next,
			"entries":   entries,
		})
	}
}
