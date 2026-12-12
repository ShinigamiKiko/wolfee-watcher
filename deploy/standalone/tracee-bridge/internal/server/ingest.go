package server

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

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

	var body io.Reader = r.Body
	switch strings.ToLower(r.Header.Get("Content-Encoding")) {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(http.MaxBytesReader(w, r.Body, (16<<20)+65536))
		if err != nil {
			http.Error(w, "invalid gzip", 400)
			return
		}
		defer zr.Close()
		body = zr
	default:
		http.Error(w, "unsupported content encoding", 415)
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

	items := make([]queueItem, 0, len(events))
	for _, te := range events {
		if te.HostName == "" {
			te.HostName = nodeName
		}
		ui := mapper.Map(te)
		if ui == nil {
			continue
		}
		encoded, err := json.Marshal(ui)
		if err != nil || len(encoded) > 9_000_000 {
			http.Error(w, "event exceeds the supported record size", http.StatusRequestEntityTooLarge)
			return
		}
		items = append(items, queueItem{Event: ui, NodeName: nodeName, RawCtxID: ui.ContainerID})
	}
	if len(items) == 0 {
		w.WriteHeader(http.StatusOK)
		return
	}
	var deliveryErr error
	if s.durableQueue != nil {
		deliveryErr = s.durableQueue.Push(items)
	} else {
		deliveryErr = s.deliver(r.Context(), items)
	}
	if deliveryErr != nil {
		s.eventsRejected.Add(int64(len(items)))
		slog.Error("tracee_accept_failed", "error", deliveryErr)
		w.Header().Set("Retry-After", "2")
		http.Error(w, "event was not durably accepted", http.StatusServiceUnavailable)
		return
	}
	s.durableAccepted.Add(int64(len(items)))
	// Only return a bounded sample of mapper-generated IDs after durable acceptance.
	samples := 0
	for _, item := range items {
		if deliverySample(item.Event.ID) {
			w.Header().Add("X-Tracee-Sample", item.Event.ID)
			samples++
			if samples == 8 {
				break
			}
		}
	}
	w.WriteHeader(http.StatusOK)
}
