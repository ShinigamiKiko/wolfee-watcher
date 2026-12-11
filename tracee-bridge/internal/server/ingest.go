package server

import (
	"compress/gzip"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
	"github.com/wolfee-watcher/tracee-bridge/internal/payload"
)

func (s *Server) handleTracee(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	defer func() {
		elapsed := time.Since(start)
		s.recordIngestLatencyMs(elapsed.Milliseconds())
		s.ingestLatencyNanos.Add(elapsed.Nanoseconds())
		s.ingestReqs.Add(1)
	}()

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	nodeName := r.URL.Query().Get("node")
	defer r.Body.Close()

	select {
	case s.ingestSlots <- struct{}{}:
		defer func() { <-s.ingestSlots }()
	default:
		s.eventsBusy.Add(1)
		w.Header().Set("Retry-After", "1")
		http.Error(w, "bridge is busy", http.StatusServiceUnavailable)
		return
	}
	var body io.Reader = r.Body
	switch strings.ToLower(r.Header.Get("Content-Encoding")) {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(http.MaxBytesReader(w, r.Body, (16<<20)+65536))
		if err != nil {
			http.Error(w, "invalid gzip", http.StatusBadRequest)
			return
		}
		defer zr.Close()
		body = zr
	default:
		http.Error(w, "unsupported content encoding", http.StatusUnsupportedMediaType)
		return
	}
	events, err := payload.ParseTraceePayloadStream(body, 16<<20)
	if err != nil {
		slog.Warn("tracee_payload_parse_failed",
			"component", "tracee-bridge/ingest",
			"node", nodeName,
			"error", err)
		switch {
		case errors.Is(err, payload.ErrReadBody):
			w.Header().Set("Retry-After", "1")
			http.Error(w, "incomplete request body", http.StatusServiceUnavailable)
		case errors.Is(err, payload.ErrTooLarge):
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		default:
			http.Error(w, "bad json", http.StatusBadRequest)
		}
		return
	}

	s.eventsTotal.Add(int64(len(events)))

	batch := make([]*mapper.UIEvent, 0, len(events))
	for _, te := range events {
		if te.HostName == "" {
			te.HostName = nodeName
		}
		ui := mapper.Map(te)
		if ui == nil {
			continue
		}
		item := queueItem{
			ev:       ui,
			nodeName: nodeName,
			rawCtxID: ui.ContainerID,
			hostPID:  te.HostProcessID,
			hostPPID: te.HostParentProcessID,
			hostTID:  te.HostThreadID,
		}
		s.enrich(item)
		batch = append(batch, ui)
	}
	if len(batch) > 0 {
		if err := s.publish(r.Context(), batch); err != nil {
			if errors.Is(err, kerr.MessageTooLarge) {
				http.Error(w, "record too large", http.StatusRequestEntityTooLarge)
				return
			}
			slog.Warn("kafka_batch_unacknowledged", "count", len(batch), "error", err)
			w.Header().Set("Retry-After", "2")
			http.Error(w, "Kafka has not acknowledged this batch", http.StatusServiceUnavailable)
			return
		}
		s.eventsAccepted.Add(int64(len(batch)))
	}
	w.WriteHeader(http.StatusOK)
}
