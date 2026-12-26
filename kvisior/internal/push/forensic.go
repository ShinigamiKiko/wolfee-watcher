package push

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/store"
)

func (h *Handler) HandleForensicEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPushBody)
	var body struct {
		NS      string                `json:"ns"`
		Pod     string                `json:"pod"`
		Entries []store.ForensicEntry `json:"entries"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if body.NS == "" || body.Pod == "" || len(body.Entries) == 0 {
		http.Error(w, `{"error":"ns, pod and entries required"}`, http.StatusBadRequest)
		return
	}
	for _, entry := range body.Entries {
		if _, err := time.Parse(time.RFC3339Nano, entry.SnappedAt); err != nil || entry.Path == "" || entry.Op == "" {
			http.Error(w, "invalid forensic entry", http.StatusBadRequest)
			return
		}
	}
	if !h.syncWrite(w, r, "FS Diff", func(ctx context.Context) error {
		return h.cluster(r).InsertForensicEvents(ctx, body.NS, body.Pod, body.Entries)
	}) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleForensicWatch(w http.ResponseWriter, r *http.Request) {
	ns := r.URL.Query().Get("ns")
	pod := r.URL.Query().Get("pod")
	if ns == "" || pod == "" {
		http.Error(w, `{"error":"ns and pod required"}`, http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodPost:
		// Older sensors drop the source parameter. Only a successful Watch
		// request through the authenticated UI can enable FS Diff storage.
		if !h.syncWrite(w, r, "forensic watch", func(ctx context.Context) error {
			return h.cluster(r).UpsertForensicWatch(ctx, ns, pod, "anomaly")
		}) {
			return
		}
	case http.MethodDelete:
		if !h.syncWrite(w, r, "forensic watch", func(ctx context.Context) error {
			return h.cluster(r).DeleteForensicWatch(ctx, ns, pod)
		}) {
			return
		}
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleForensicDiff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ns := r.URL.Query().Get("ns")
	pod := r.URL.Query().Get("pod")
	if ns == "" || pod == "" {
		http.Error(w, `{"error":"ns and pod required"}`, http.StatusBadRequest)
		return
	}
	if h.store == nil {
		http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	entries, err := h.cluster(r).QueryForensicEvents(ctx, ns, pod)
	if err != nil {
		http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"entries": entries})
}

func (h *Handler) HandleForensicWatchesPull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if h.store == nil {
		http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	watches, err := h.cluster(r).ListActiveForensicWatches(ctx)
	if err != nil {
		http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"watches": watches})
}
