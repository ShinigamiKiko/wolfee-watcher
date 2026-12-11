package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/wolfee-watcher/sensor/internal/collector"
)

func (s *Server) SnapshotChanges() <-chan struct{} { return s.snapshotChanged }

func (s *Server) SetSnapshot(snap *collector.Snapshot) {
	raw, err := json.Marshal(snap)
	if err != nil {
		log.Printf("[sensor] snapshot marshal failed: %v", err)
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
	retry := s.persistedETag != etag
	s.mu.RUnlock()
	if same {
		if retry {
			s.storeSnapshotInPG(cached, etag)
		}
		return
	}
	gz, err := gzipBytes(raw)
	if err != nil {
		log.Printf("[sensor] snapshot gzip failed: %v", err)
		return
	}
	maxMB := envInt("SENSOR_MAX_SNAPSHOT_MB", 0)
	if maxMB > 0 && len(gz) > maxMB*1024*1024 {
		log.Printf("[sensor] snapshot skipped: gzip size=%d exceeds SENSOR_MAX_SNAPSHOT_MB=%d", len(gz), maxMB)
		return
	}
	s.mu.Lock()
	s.snapGzip = gz
	s.snapETag = etag
	s.snapshotAt = snap.CollectedAt
	s.snapStruct = snap
	s.podNode = snapshotPodNode(snap)
	s.podCount = len(snap.Pods)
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
			http.Error(w, "snapshot not ready yet", http.StatusServiceUnavailable)
			return
		}
	}
	w.Header().Add("Vary", "Accept-Encoding")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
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
	s.podCount = len(index)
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
		log.Printf("[sensor] snapshot sync failed: %v", err)
	}
}

func (s *Server) storeSnapshotInPG(gz []byte, etag string) {
	if s.ls == nil || len(gz) == 0 || etag == "" {
		return
	}
	if err := s.ls.SetSnapshotCache(s.ctx, gz, etag); err != nil {
		log.Printf("[sensor] kvisior snapshot cache write failed: %v", err)
		return
	}
	s.mu.Lock()
	s.persistedETag = etag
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
