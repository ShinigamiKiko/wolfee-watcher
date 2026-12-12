package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/pkg/env"
	"github.com/wolfee-watcher/pkg/httputil"
	"github.com/wolfee-watcher/pkg/mtls"
	"github.com/wolfee-watcher/sensor/internal/collector"
	"github.com/wolfee-watcher/sensor/internal/logstore"
)

type AlerterStats interface {
	Stats() (rules int, staleSec float64, buffered, capacity int, dropped, lost, unrecovered int64)
}

type Server struct {
	snapshotChanged chan struct{}
	watcherPods     cache.SharedIndexInformer
	collecting      atomic.Bool
	addr            string
	ctx             context.Context
	client          kubernetes.Interface
	mu              sync.RWMutex
	snapGzip        []byte
	snapETag        string
	persistedETag   string
	persistedAt     time.Time
	snapStruct      *collector.Snapshot
	podNode         map[string]string
	snapshotAt      time.Time
	ls              *logstore.Store
	httpClient      *http.Client
	reqTotal        atomic.Int64
	reqErrors       atomic.Int64
	reqLatency      atomic.Int64
	debugLogs       bool
	kubeletLogsOnly bool
	started         time.Time
	alerter         AlerterStats
}

func (s *Server) SetAlerterStats(a AlerterStats) {
	s.mu.Lock()
	s.alerter = a
	s.mu.Unlock()
}

func (s *Server) alerterStats() AlerterStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.alerter
}

func (s *Server) GetSnapshot() *collector.Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapStruct
}

func New(ctx context.Context, addr string, client kubernetes.Interface, ls *logstore.Store, httpClient *http.Client) *Server {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &Server{
		snapshotChanged: make(chan struct{}, 1),
		addr:            addr,
		ctx:             ctx,
		client:          client,
		ls:              ls,
		httpClient:      httpClient,
		kubeletLogsOnly: env.Bool("SENSOR_KUBELET_LOGS_ONLY", false),
		debugLogs:       env.Bool("SENSOR_DEBUG_LOGS", false),
		started:         time.Now(),
	}
}

func (s *Server) Run() error {
	s.startWatcherIndex()

	go s.runSnapshotSyncLoop()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", httputil.CORS(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"status": "ok", "service": "sensor"})
	}))
	mux.HandleFunc("/api/snapshot", httputil.CORS(s.handleSnapshot))
	mux.HandleFunc("/api/pods/", httputil.CORS(s.handlePodLogs))
	mux.HandleFunc("/api/forensic/watch/", httputil.CORS(func(w http.ResponseWriter, r *http.Request) { s.handleForensicWatch(w, r) }))
	mux.HandleFunc("/api/forensic/diff/", httputil.CORS(func(w http.ResponseWriter, r *http.Request) { s.handleForensicDiff(w, r) }))
	mux.HandleFunc("/api/forensic/tar/", httputil.CORS(func(w http.ResponseWriter, r *http.Request) { s.handleForensicTar(w, r) }))
	mux.HandleFunc("/api/nodes/", httputil.CORS(s.handleNodeRoutes))
	mux.HandleFunc("/stats", httputil.CORS(s.handleStats))

	logSensorRoutes(s.addr)
	go s.runHealthServer()
	return mtls.ListenAuto(s.ctx, s.addr, mtls.SecureMuxExcept(s.logRequests(mux), "/health"), mtls.Sensor, true)
}

func (s *Server) runSnapshotSyncLoop() {
	ticker := time.NewTicker(90 * time.Second)
	defer ticker.Stop()
	s.syncPodNodeFromPG()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.syncPodNodeFromPG()
		}
	}
}

func logSensorRoutes(addr string) {
	slog.Info("server_listening", "component", "sensor/server", "addr", addr)

}

func (s *Server) runHealthServer() {
	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/health", httputil.CORS(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","service":"sensor"}`)
	}))
	slog.Info("health_listener_started", "component", "sensor/server", "addr", ":8081")
	if err := http.ListenAndServe(":8081", healthMux); err != nil {
		slog.Error("health_listener_failed", "component", "sensor/server", "error", err)
	}
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		dur := time.Since(start)
		s.reqTotal.Add(1)
		s.reqLatency.Add(dur.Nanoseconds())
		if rw.status >= 400 {
			s.reqErrors.Add(1)
		}
		if s.debugLogs || rw.status >= 500 {
			slog.Info("http_request", "component", "sensor/server", "method", r.Method, "path", r.URL.Path, "status", rw.status, "duration", dur.Round(time.Millisecond))
		}
	})
}

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	total := s.reqTotal.Load()
	avgMs := 0.0
	if total > 0 {
		avgMs = float64(s.reqLatency.Load()) / float64(total) / float64(time.Millisecond)
	}
	stats := map[string]any{
		"service":              "sensor",
		"http_requests_total":  total,
		"http_requests_errors": s.reqErrors.Load(),
		"http_request_avg_ms":  avgMs,
		"uptime":               time.Since(s.started).Round(time.Second).String(),
	}
	if a := s.alerterStats(); a != nil {
		rules, staleSec, buffered, capacity, dropped, lost, unrecovered := a.Stats()
		stats["alert_rules"] = rules
		stats["policy_stale_sec"] = staleSec
		stats["alert_queue_len"] = buffered
		stats["alert_queue_cap"] = capacity
		stats["alert_queue_dropped"] = dropped
		stats["alert_queue_lost"] = lost
		stats["alerts_unrecovered"] = unrecovered
		if source, ok := a.(interface{ AlertSpoolStatus() alertspkg.SpoolStatus }); ok {
			// Spool pending counts files, not individual alerts or RAM slots.
			stats["alert_spool"] = source.AlertSpoolStatus()
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(stats)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (rw *statusRecorder) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

func (rw *statusRecorder) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

// SetCollecting tracks the lifetime of the elected local collector.
func (s *Server) SetCollecting(active bool) { s.collecting.Store(active) }
