package push

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/store"
)

var pullableIntegrations = map[string]bool{"harbor": true}

type scanTimestamp struct{}

// WithScanTimestamp supplies a stable observation time when a legacy report
// has no scannedAt. Replaying a Kafka record must not make it newer.
func WithScanTimestamp(ctx context.Context, at time.Time) context.Context {
	return context.WithValue(ctx, scanTimestamp{}, at)
}

func (h *Handler) HandleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSnapshotBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	scan, err := store.DecodeImageScan(raw)
	if err != nil {
		http.Error(w, "invalid image scan", http.StatusBadRequest)
		return
	}
	if scan.ScannedAt.IsZero() {
		scan.ScannedAt, _ = r.Context().Value(scanTimestamp{}).(time.Time)
	}
	if !h.syncWrite(w, r, "image scan", func(ctx context.Context) error {
		return h.cluster(r).SaveImageScan(ctx, scan)
	}) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleAuditRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSnapshotBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var meta struct {
		Tool      string    `json:"tool"`
		RunID     string    `json:"runId"`
		Status    string    `json:"status"`
		StartedAt time.Time `json:"startedAt"`
		DoneAt    time.Time `json:"doneAt"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if meta.Tool != "bench" && meta.Tool != "hunter" {
		http.Error(w, `{"error":"tool must be bench or hunter"}`, http.StatusBadRequest)
		return
	}
	data := append(json.RawMessage(nil), raw...)
	if !h.syncWrite(w, r, "audit run", func(ctx context.Context) error {
		return h.cluster(r).InsertAuditRun(ctx, meta.Tool, meta.RunID, meta.Status, meta.StartedAt, meta.DoneAt, data)
	}) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleHistories(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSnapshotBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "invalid history request", http.StatusBadRequest)
		return
	}
	items, err := store.DecodeImageHistories(raw)
	if err != nil {
		http.Error(w, "invalid image history", http.StatusBadRequest)
		return
	}
	if !h.syncWrite(w, r, "image history", func(ctx context.Context) error {
		return h.cluster(r).SaveImageHistories(ctx, items)
	}) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleIntegrationPull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		http.Error(w, `{"error":"kind required"}`, http.StatusBadRequest)
		return
	}
	if !pullableIntegrations[kind] {
		http.Error(w, `{"error":"integration kind not available"}`, http.StatusForbidden)
		return
	}
	if h.store == nil {
		http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	cfg, ok, err := h.store.GetEnabledIntegration(ctx, kind)
	if err != nil {
		slog.Error("integration_pull_failed",
			"component", "kvisior/push",
			"kind", kind,
			"error", err)
		http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(cfg)
}

func (h *Handler) HandleScannerStatePush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSnapshotBody)
	var body struct {
		Key  string          `json:"key"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if body.Key == "" || len(body.Data) == 0 {
		http.Error(w, `{"error":"key and data required"}`, http.StatusBadRequest)
		return
	}
	key, data := body.Key, append(json.RawMessage(nil), body.Data...)
	if !h.syncWrite(w, r, "scanner state", func(ctx context.Context) error {
		return h.cluster(r).PutScannerState(ctx, key, data)
	}) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleScannerStatePull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		http.Error(w, `{"error":"key required"}`, http.StatusBadRequest)
		return
	}
	if h.store == nil {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	data, ok, err := h.cluster(r).GetScannerState(ctx, key)
	if err != nil {
		http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}
