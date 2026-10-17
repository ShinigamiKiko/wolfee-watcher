package push

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/hub"
)

func (h *Handler) HandleSensorSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSnapshotBody)
	var snapshot json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&snapshot); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.localHub.Publish(hub.Event{Cluster: clusterctx.ForPush(r), Type: "sensor_snapshot", Data: snapshot})
	slog.Info("sensor_snapshot_ingested",
		"component", "kvisior/push",
		"bytes", len(snapshot))
	w.WriteHeader(http.StatusNoContent)
}

const snapshotCacheKey = "cluster-snapshot-gzip"

func (h *Handler) HandleSnapshotCachePush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	etag := r.URL.Query().Get("etag")
	if etag == "" {
		http.Error(w, `{"error":"etag required"}`, http.StatusBadRequest)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSnapshotBody))
	if err != nil || len(data) == 0 {
		http.Error(w, `{"error":"body required"}`, http.StatusBadRequest)
		return
	}
	body := append([]byte(nil), data...)
	if !h.syncWrite(w, r, "snapshot cache", func(ctx context.Context) error {
		return h.cluster(r).PutSnapshotCache(ctx, snapshotCacheKey, body, etag)
	}) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleSnapshotCachePull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if h.store == nil {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	data, etag, err := h.cluster(r).GetSnapshotCache(ctx, snapshotCacheKey)
	if err != nil {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("X-Snapshot-ETag", etag)
	w.Write(data)
}
