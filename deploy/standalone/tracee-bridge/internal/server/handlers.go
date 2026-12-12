package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/tracee-bridge/internal/hub"
	"github.com/wolfee-watcher/tracee-bridge/internal/k8s"
)

// Sample disk usage outside the probe path. A long queue must not time out
// liveness checks or trigger a restart while Kafka is recovering.
func (s *Server) monitorDelivery() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		snapshot := s.durableQueue.Stats()
		s.queueHealth.Store(&snapshot)
		if deliveryStatus(snapshot) != "ok" {
			slog.Warn("tracee_delivery_backlog", "records", snapshot.Records, "bytes", snapshot.UsedBytes, "capacity", snapshot.CapacityBytes, "oldest_seconds", snapshot.OldestAgeSeconds, "quarantined", snapshot.Quarantined, "error", snapshot.Error)
		}
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func deliveryStatus(q alertspkg.QueueStats) string {
	if q.Error != "" || q.Full {
		return "blocked"
	}
	if q.OldestAgeSeconds >= 60 || q.Quarantined > 0 || (q.CapacityBytes > 0 && q.UsedBytes >= q.CapacityBytes-q.CapacityBytes/10) {
		return "degraded"
	}
	return "ok"
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if q := s.queueHealth.Load(); s.durableQueue != nil && (q == nil || deliveryStatus(*q) == "blocked") {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	s.handleHealth(w, r)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	state := "ok"
	var q alertspkg.QueueStats
	if current := s.queueHealth.Load(); current != nil {
		q = *current
		state = deliveryStatus(q)
	} else if s.durableQueue != nil {
		state = "starting"
	}
	rulesReady := s.hub.AlertRulesReady()
	if !rulesReady && state == "ok" {
		state = "degraded"
	}
	json.NewEncoder(w).Encode(map[string]any{
		"status":               state,
		"rules_ready":          rulesReady,
		"queue_records":        q.Records,
		"queue_bytes":          q.UsedBytes,
		"queue_capacity_bytes": q.CapacityBytes,
		"oldest_seconds":       q.OldestAgeSeconds,
		"queue_quarantined":    q.Quarantined,
		"accepted":             s.durableAccepted.Load(),
		"published":            s.eventsAccepted.Load(),
		"publish_quarantined":  s.hub.PublishedQuarantineCount(),
		"delivery_retries":     s.deliveryFailures.Load(),
		"last_published_unix":  s.lastDelivery.Load(),
		"service":              "tracee-bridge",
		"uptime":               time.Since(s.startTime).Round(time.Second).String(),
		"pg_mode":              s.hub.PGMode(),
	})
}

func (s *Server) recordIngestLatencyMs(ms int64) {
	for i, bound := range histBoundsMs {
		if ms <= bound {
			s.ingestHist[i].Add(1)
			return
		}
	}
	s.ingestHist[len(histBoundsMs)].Add(1)
}

func (s *Server) computeIngestP99() float64 {
	var counts [11]int64
	var total int64
	for i := range counts {
		counts[i] = s.ingestHist[i].Load()
		total += counts[i]
	}
	if total == 0 {
		return 0
	}
	target := int64(math.Ceil(float64(total) * 0.99))
	var cum int64
	for i, c := range counts {
		cum += c
		if cum >= target {
			if i < len(histBoundsMs) {
				return float64(histBoundsMs[i])
			}
			return float64(histBoundsMs[len(histBoundsMs)-1]) * 2
		}
	}
	return float64(histBoundsMs[len(histBoundsMs)-1]) * 2
}

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	ingestReqs := s.ingestReqs.Load()
	ingestLatencyNs := s.ingestLatencyNanos.Load()
	queryReqs := s.queryReqs.Load()
	queryLatencyNs := s.queryLatencyNanos.Load()
	ingestAvgMs := 0.0
	queryAvgMs := 0.0
	if ingestReqs > 0 {
		ingestAvgMs = float64(ingestLatencyNs) / float64(ingestReqs) / float64(time.Millisecond)
	}
	if queryReqs > 0 {
		queryAvgMs = float64(queryLatencyNs) / float64(queryReqs) / float64(time.Millisecond)
	}
	queueLen := len(s.eventQueue)
	q := s.durableQueue.Stats()
	if s.durableQueue != nil {
		queueLen = q.Records
	}
	queueCap := cap(s.eventQueue)
	queueMode := "synchronous"
	if s.durableQueue != nil {
		queueCap = 0
		queueMode = "disk"
	}
	queueFillPct := 0.0
	if q.CapacityBytes > 0 {
		queueFillPct = float64(q.UsedBytes) / float64(q.CapacityBytes) * 100
	} else if queueCap > 0 {
		queueFillPct = float64(queueLen) / float64(queueCap) * 100.0
	}
	kafkaBufRecs, kafkaBufBytes := s.hub.KafkaProducerBuffered()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"events_total":            s.eventsTotal.Load(),
		"events_accepted":         s.eventsAccepted.Load(),
		"publish_quarantined":     s.hub.PublishedQuarantineCount(),
		"events_rejected":         s.eventsRejected.Load(),
		"events_rate_limited":     s.eventsRateLimited.Load(),
		"events_busy":             s.eventsBusy.Load(),
		"events_dropped":          s.eventsDropped.Load(),
		"events_overflow":         s.eventsOverflow.Load(),
		"query_timeouts":          s.queryTimeouts.Load(),
		"ingest_avg_ms":           ingestAvgMs,
		"query_avg_ms":            queryAvgMs,
		"sse_drops":               s.hub.SSEDrops(),
		"sse_evictions":           s.hub.SSEEvictions(),
		"clients":                 s.hub.ClientCount(),
		"history":                 s.hub.HistoryLen(),
		"pg_mode":                 s.hub.PGMode(),
		"uptime_sec":              int64(time.Since(s.startTime).Seconds()),
		"ingest_queue_len":        queueLen,
		"ingest_queue_durable":    q,
		"delivery_status":         deliveryStatus(q),
		"delivery_retries":        s.deliveryFailures.Load(),
		"events_durably_accepted": s.durableAccepted.Load(),
		"last_published_unix":     s.lastDelivery.Load(),
		"ingest_queue_mode":       queueMode,
		"ingest_queue_cap":        queueCap,
		"ingest_queue_pct":        queueFillPct,
		"ingest_workers":          s.ingestWorkers,
		"hub_received":            s.hub.Received(),
		"hub_passed":              s.hub.Passed(),
		"hub_dropped":             s.hub.HubDropped(),
		"dedup_skipped":           s.hub.DedupSkipped(),
		"kafka_topic":             s.hub.KafkaTopic(),
		"kafka_buffered_records":  kafkaBufRecs,
		"kafka_buffered_bytes":    kafkaBufBytes,
		"ingest_p99_ms":           s.computeIngestP99(),
	})
}

func (s *Server) handleComponents(w http.ResponseWriter, _ *http.Request) {
	type entry struct {
		ID    string `json:"id"`
		Label string `json:"label"`
		NS    string `json:"namespace"`
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Alive int32  `json:"alive"`
		Total int32  `json:"total"`
		Found bool   `json:"found"`
	}

	metrics := s.metrics.Load()
	if metrics == nil {
		http.Error(w, "metrics warming up", http.StatusServiceUnavailable)
		return
	}
	byID := make(map[string]k8s.ComponentMetrics, len(metrics.Components))
	for _, cm := range metrics.Components {
		byID[cm.ID] = cm
	}
	ns := currentNamespace()
	out := make([]entry, 0, len(defaultComponents()))
	for _, parts := range configuredComponents() {
		st, ok := byID[parts[0]]
		out = append(out, entry{
			ID:    parts[0],
			Label: parts[1],
			NS:    ns,
			Name:  parts[3],
			Kind:  parts[2],
			Alive: st.PodsReady,
			Total: st.PodsTotal,
			Found: ok && st.Error == "",
		})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"components": out})
}

func (s *Server) handleK8sMetrics(w http.ResponseWriter, _ *http.Request) {
	result := s.metrics.Load()
	if result == nil {
		http.Error(w, "metrics warming up", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (s *Server) handleKafkaStats(w http.ResponseWriter, r *http.Request) {
	result := s.kafkaStats.Load()
	if result == nil {
		http.Error(w, "metrics warming up", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (s *Server) handleEventsQuery(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	defer func() {
		s.queryLatencyNanos.Add(time.Since(start).Nanoseconds())
		s.queryReqs.Add(1)
	}()

	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rlKey := strings.TrimSpace(r.Header.Get("X-Acting-User"))
	if rlKey == "" {
		rlKey = clientIP(r)
	}
	if !s.queryLimiter.Allow(rlKey) {
		s.eventsRejected.Add(1)
		s.eventsRateLimited.Add(1)
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	select {
	case s.querySem <- struct{}{}:
		defer func() { <-s.querySem }()
	default:
		s.eventsRejected.Add(1)
		s.eventsBusy.Add(1)
		http.Error(w, "server busy", http.StatusServiceUnavailable)
		return
	}

	q := r.URL.Query()
	hours := 6
	if v := q.Get("hours"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			hours = n
		}
	}
	limit := int64(1000)
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 50000 {
		limit = 50000
	}

	nsFilter := q.Get("namespace")
	podFilter := q.Get("pod")
	containerFilter := q.Get("container")

	ctx, cancel := context.WithTimeout(r.Context(), s.queryTimeout)
	defer cancel()
	before, err := hub.ParseHistoryCursor(q.Get("before"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rawEvents, truncated, next, err := s.hub.WindowPage(ctx, hours, limit, nsFilter, podFilter, containerFilter, before, q.Get("source") == "1")
	if err != nil {
		if ctx.Err() != nil {
			s.eventsRejected.Add(1)
			s.queryTimeouts.Add(1)
			http.Error(w, "query timeout", http.StatusGatewayTimeout)
		} else {
			http.Error(w, "history read failed", http.StatusInternalServerError)
		}
		return
	}

	if len(rawEvents) == 0 {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"events":    []json.RawMessage{},
			"hours":     hours,
			"truncated": false,
			"count":     0,
			"pg_mode":   s.hub.PGMode(),
		})
		return
	}

	filtered := make([]json.RawMessage, 0, len(rawEvents))
	for _, raw := range rawEvents {
		filtered = append(filtered, json.RawMessage(raw))
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"events":     filtered,
		"hours":      hours,
		"truncated":  truncated,
		"nextBefore": next,
		"count":      len(filtered),
		"pg_mode":    s.hub.PGMode(),
	})
}

func currentNamespace() string {
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		return "default"
	}
	return ns
}

func configuredComponents() [][4]string {
	defaults := defaultComponents()
	if v := os.Getenv("COMPONENTS"); v != "" {
		defaults = strings.Split(v, ",")
	}
	out := make([][4]string, 0, len(defaults))
	for _, spec := range defaults {
		parts := strings.SplitN(strings.TrimSpace(spec), "|", 4)
		if len(parts) != 4 {
			continue
		}
		out = append(out, [4]string{parts[0], parts[1], parts[2], parts[3]})
	}
	return out
}

func (s *Server) refreshMetrics() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for s.ctx.Err() == nil {
		comps := make([]k8s.ComponentSpec, 0, len(defaultComponents()))
		for _, parts := range configuredComponents() {
			comps = append(comps, k8s.ComponentSpec{ID: parts[0], Label: parts[1], Kind: parts[2], Name: parts[3]})
		}
		result := s.podCache.K8sMetrics(currentNamespace(), comps)
		s.metrics.Store(&result)
		ctx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
		stats := s.hub.KafkaAdminStats(ctx)
		stats.Postgres = s.hub.PGMetrics(ctx)
		cancel()
		s.kafkaStats.Store(&stats)
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
