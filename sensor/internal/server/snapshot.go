package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wolfee-watcher/pkg/env"
	"github.com/wolfee-watcher/sensor/internal/collector"
)

func (s *Server) SnapshotChanges() <-chan struct{} { return s.snapshotChanged }

// The intake edge keeps its snapshot only in memory. Refresh the lease even
// when no object has changed, reusing the existing compressed representation.
const snapshotCacheRefresh = time.Minute

func (s *Server) SetSnapshot(snap *collector.Snapshot) {
	raw, err := json.Marshal(snap)
	if err != nil {
		slog.Error("snapshot_marshal_failed", "component", "sensor/snapshot", "error", err)
		return
	}
	// CollectedAt is collection metadata. Hash the remaining JSON fields once.
	// Keep the original payload (and timestamp) for unchanged representations.
	_, fields, ok := bytes.Cut(raw, []byte(`",`))
	if !ok || !bytes.HasPrefix(raw, []byte(`{"collected_at":"`)) {
		fields = raw
	}
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(fields))
	s.mu.RLock()
	same := s.snapStruct != nil && s.snapETag == etag
	cached := s.snapGzip
	retry := s.persistedETag != etag || time.Since(s.persistedAt) >= snapshotCacheRefresh
	s.mu.RUnlock()
	if same {
		if retry {
			s.storeSnapshotInPG(cached, etag)
		}
		return
	}
	gz, err := gzipBytes(raw)
	if err != nil {
		slog.Error("snapshot_gzip_failed", "component", "sensor/snapshot", "error", err)
		return
	}
	maxMB := env.Int("SENSOR_MAX_SNAPSHOT_MB", 0)
	if maxMB > 0 && len(gz) > maxMB*1024*1024 {
		slog.Warn("snapshot_too_large", "component", "sensor/snapshot", "size", len(gz), "max_mb", maxMB)
		return
	}
	podNode := snapshotPodNode(snap)
	s.mu.Lock()
	if snap.CollectedAt.Before(s.snapshotAt) {
		s.mu.Unlock()
		return
	}
	s.snapGzip, s.snapETag, s.snapshotAt = gz, etag, snap.CollectedAt
	s.snapStruct, s.podNode = snap, podNode
	s.mu.Unlock()
	select {
	case s.snapshotChanged <- struct{}{}:
	default:
	}
	s.storeSnapshotInPG(gz, etag)
}

func snapshotPodNode(snap *collector.Snapshot) map[string]string {
	podNode := make(map[string]string, len(snap.Pods))
	for _, p := range snap.Pods {
		podNode[p.Namespace+"/"+p.Name] = p.Spec.NodeName
	}
	return podNode
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	gzSnap := s.snapGzip
	etag := s.snapETag
	s.mu.RUnlock()
	if len(gzSnap) == 0 {
		var err error
		gzSnap, etag, err = s.refreshSnapshotFromPG(r.Context(), true)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			json.NewEncoder(w).Encode(map[string]any{"error": "snapshot not ready yet"})
			return
		}
	}
	gzipOK, identityOK := snapshotEncoding(strings.Join(r.Header.Values("Accept-Encoding"), ","))
	w.Header().Add("Vary", "Accept-Encoding")
	if !gzipOK && !identityOK {
		w.WriteHeader(http.StatusNotAcceptable)
		return
	}
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	if gzipOK {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzSnap)
		return
	}
	raw, err := gunzipBytes(gzSnap)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"error": "snapshot decode failed"})
		return
	}
	_, _ = w.Write(raw)
}

func snapshotEncoding(header string) (gzipPreferred, identityAllowed bool) {
	qualities := map[string]float64{}
	for _, entry := range strings.Split(header, ",") {
		coding, param, hasParam := strings.Cut(entry, ";")
		q := 1.0
		if hasParam {
			name, value, ok := strings.Cut(param, "=")
			parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "q") || err != nil || !(parsed >= 0 && parsed <= 1) {
				parsed = 0
			}
			q = parsed
		}
		qualities[strings.ToLower(strings.TrimSpace(coding))] = q
	}
	gz, ok := qualities["gzip"]
	if !ok {
		gz = qualities["*"]
	}
	identity, explicit := qualities["identity"]
	wild, wildcard := qualities["*"]
	identityAllowed = identity > 0 || !explicit && (!wildcard || wild > 0)
	return gz > 0 && (!explicit || gz >= identity), identityAllowed
}

func (s *Server) refreshSnapshotFromPG(ctx context.Context, onlyIfEmpty bool) ([]byte, string, error) {
	gz, etag, err := s.loadSnapshotFromPG(ctx)
	s.mu.RLock()
	if err == nil && etag == s.snapETag && len(s.snapGzip) > 0 {
		gz = s.snapGzip
		s.mu.RUnlock()
		return gz, etag, nil
	}
	s.mu.RUnlock()
	var snap collector.Snapshot
	var index map[string]string
	if err == nil {
		var raw []byte
		raw, err = gunzipBytes(gz)
		if err == nil {
			err = json.Unmarshal(raw, &snap)
		}
		if err == nil {
			index = snapshotPodNode(&snap)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Recheck after the read and decode: a local collection may have finished first.
	if len(s.snapGzip) > 0 && (onlyIfEmpty || !snap.CollectedAt.After(s.snapshotAt)) {
		return s.snapGzip, s.snapETag, nil
	}
	if err != nil {
		return nil, "", err
	}
	s.snapGzip, s.snapETag, s.snapshotAt = gz, etag, snap.CollectedAt
	s.podNode = index
	// Only a locally collected snapshot drives the leader's deploy alerts.
	s.snapStruct = nil
	return gz, etag, nil
}

func (s *Server) syncPodNodeFromPG() {
	if s.ls == nil || s.collecting.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
	defer cancel()
	if _, _, err := s.refreshSnapshotFromPG(ctx, false); err != nil {
		slog.Debug("snapshot_sync_failed", "component", "sensor/snapshot", "error", err)
	}
}

func (s *Server) storeSnapshotInPG(gz []byte, etag string) {
	if s.ls == nil || len(gz) == 0 || etag == "" {
		return
	}
	if err := s.ls.SetSnapshotCache(s.ctx, gz, etag); err != nil {
		slog.Error("snapshot_cache_write_failed", "component", "sensor/snapshot", "error", err)
		return
	}
	s.mu.Lock()
	s.persistedETag = etag
	s.persistedAt = time.Now()
	s.mu.Unlock()
}

func (s *Server) loadSnapshotFromPG(ctx context.Context) ([]byte, string, error) {
	if s.ls == nil {
		return nil, "", fmt.Errorf("snapshot cache disabled")
	}
	return s.ls.GetSnapshotCache(ctx)
}

func gzipBytes(raw []byte) ([]byte, error) {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := gz.Write(raw); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func gunzipBytes(gzData []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	return io.ReadAll(gz)
}
