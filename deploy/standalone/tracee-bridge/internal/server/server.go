package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/pkg/httputil"
	"github.com/wolfee-watcher/pkg/mtls"
	"github.com/wolfee-watcher/tracee-bridge/internal/hub"
	"github.com/wolfee-watcher/tracee-bridge/internal/k8s"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
	"github.com/wolfee-watcher/tracee-bridge/internal/ratelimit"
)

func defaultComponents() []string {
	return []string{
		"tracee-bridge|Tracee Bridge|deployment|tracee-bridge",
		"scanner-agent|Scanner Agent|deployment|scanner-agent",
		"tracee-ebpf|Tracee eBPF|daemonset|tracee",
		"kafka|Kafka|statefulset|kafka",
		"postgres|PostgreSQL|statefulset|postgres",
		"sensor|Sensor|deployment|sensor",
		"sentry-audit|Sentry Audit|deployment|sentry-audit",
		"anomaly-detector|Anomaly Detector|deployment|anomaly-detector",
		"honey-operator|Honey Operator|deployment|honey-operator",
		"audit-runner|Audit Runner|deployment|audit-runner",
		"forensic-watcher|Forensic Watcher|daemonset|forensic-watcher",
		"cert-server|Cert Server|deployment|cert-server",
	}
}

var histBoundsMs = []int64{1, 2, 5, 10, 25, 50, 100, 250, 500, 1000}

type queueItem struct {
	settled  bool            // retained by the spool worker across retries, never serialized
	Event    *mapper.UIEvent `json:"event"`
	NodeName string          `json:"node"`
	RawCtxID string          `json:"containerId"`
}

type Server struct {
	metrics            atomic.Pointer[k8s.K8sMetricsResult]
	kafkaStats         atomic.Pointer[hub.KafkaAdminResult]
	ctx                context.Context
	hub                *hub.Hub
	addr               string
	podCache           *k8s.PodCache
	eventsTotal        atomic.Int64
	eventsAccepted     atomic.Int64
	durableAccepted    atomic.Int64
	deliveryFailures   atomic.Int64
	lastDelivery       atomic.Int64
	queueHealth        atomic.Pointer[alertspkg.QueueStats]
	eventsRejected     atomic.Int64
	eventsRateLimited  atomic.Int64
	eventsBusy         atomic.Int64
	eventsDropped      atomic.Int64
	eventsOverflow     atomic.Int64
	queryTimeouts      atomic.Int64
	startTime          time.Time
	ingestReqs         atomic.Int64
	ingestLatencyNanos atomic.Int64
	queryReqs          atomic.Int64
	queryLatencyNanos  atomic.Int64

	eventQueue    chan queueItem
	durableQueue  *alertspkg.PushQueue[[]queueItem]
	ingestWorkers int

	querySem     chan struct{}
	queryLimiter *ratelimit.Limiter
	queryTimeout time.Duration
	debugLogs    bool

	ingestHist [11]atomic.Int64
}

func New(ctx context.Context, h *hub.Hub, addr string) *Server {
	queryConc := envInt("TRACEE_QUERY_MAX_CONCURRENCY", 4)
	queryPerMin := envInt("TRACEE_QUERY_RATE_PER_MIN", 240)
	queryTimeoutMS := envInt("TRACEE_QUERY_TIMEOUT_MS", 4000)

	queueSize := envInt("TRACEE_INGEST_QUEUE_SIZE", 50000)
	workers := 1 // One ordered durable worker, with Kafka batch production.

	s := &Server{
		ctx:           ctx,
		hub:           h,
		addr:          addr,
		podCache:      k8s.New(ctx),
		startTime:     time.Now(),
		eventQueue:    make(chan queueItem, queueSize),
		ingestWorkers: workers,
		querySem:      make(chan struct{}, queryConc),
		queryLimiter:  ratelimit.New(max(10, queryPerMin/6), queryPerMin),
		queryTimeout:  time.Duration(queryTimeoutMS) * time.Millisecond,
		debugLogs:     envBool("TRACEE_BRIDGE_DEBUG_LOGS", false),
	}

	if os.Getenv("DELIVERY_SPOOL_DIR") != "" {
		s.durableQueue = alertspkg.NewPushQueue("tracee-ingest", queueSize, 16, 4, time.Second, 20*time.Second,
			func(ctx context.Context, batches [][]queueItem) bool {
				if err := s.deliver(ctx, batches...); err != nil {
					s.deliveryFailures.Add(1)
					slog.Warn("tracee_delivery_retry", "error", err)
					return false
				}
				return true
			})
		go s.monitorDelivery()
		go func() { <-ctx.Done(); s.durableQueue.Close() }()
	}

	slog.Info("ingest_pipeline_started",
		"component", "tracee-bridge/server",
		"queue_capacity", queueSize,
		"workers", workers,
		"query_max_concurrency", queryConc,
		"query_rate_per_min", queryPerMin,
		"query_timeout_ms", queryTimeoutMS)

	return s
}

func (s *Server) deliver(ctx context.Context, batches ...[]queueItem) error {
	var items []*queueItem
	for _, batch := range batches {
		for i := range batch {
			if !batch[i].settled {
				items = append(items, &batch[i])
			}
		}
	}
	var unknown []string
	for _, item := range items {
		if item.Event != nil && (item.Event.Pod == "" || item.Event.Namespace == "" || item.Event.PodUID == "") && item.RawCtxID != "" {
			unknown = append(unknown, item.RawCtxID)
		}
	}
	// The batch is already in the durable queue here. Bound the wait so an
	// unavailable Kubernetes API or non-Kubernetes container cannot stop it.
	s.podCache.WaitForUnknown(ctx, unknown, time.Duration(envInt("TRACEE_POD_WAIT_MS", 2000))*time.Millisecond)
	if err := ctx.Err(); err != nil {
		return err
	}
	events := make([]*mapper.UIEvent, 0, len(items))
	unresolved := 0
	for _, item := range items {
		if !item.enrich(s.podCache) {
			unresolved++
		}
		events = append(events, item.Event)
	}
	if unresolved > 0 {
		slog.Warn("tracee_pod_enrichment_unresolved", "events", unresolved)
	}
	return s.hub.PublishTracked(ctx, events, func(i int, quarantined bool) {
		items[i].settled = true
		ev := events[i]
		if quarantined {
			slog.Warn("tracee_delivery_quarantined", "event_id", ev.ID)
			return
		}
		s.eventsAccepted.Add(1)
		if deliverySample(ev.ID) {
			slog.Info("tracee_delivery_sample", "stage", "published", "event_id", ev.ID)
		}
		s.lastDelivery.Store(time.Now().Unix())
	})
}

// Keep the predicate in sync with the hub consumer and relay.
func deliverySample(id string) bool {
	if len(id) != 64 || id[:3] != "000" {
		return false
	}
	for _, c := range id[3:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (item queueItem) enrich(cache *k8s.PodCache) bool {
	ui := item.Event
	// hostName can be the container's UTS hostname. Use the relay's
	// spec.nodeName before applying the cache's cross-node check.
	if item.NodeName != "" {
		ui.Node = item.NodeName
	}
	if item.RawCtxID == "" {
		return true
	}
	return cache.Enrich(item.RawCtxID, &ui.Pod, &ui.Namespace, &ui.Node, &ui.PodUID) || (ui.Pod != "" && ui.Namespace != "" && ui.PodUID != "")
}

func (s *Server) Run() error {
	if s.podCache != nil && s.hub != nil {
		go s.refreshMetrics()
	}
	traceMux := http.NewServeMux()
	traceMux.HandleFunc("/tracee/event", httputil.CORS(s.handleTracee))
	traceMux.HandleFunc("/health", httputil.CORS(s.handleHealth))
	traceMux.HandleFunc("/ready", s.handleReady)

	traceeSrv := &http.Server{
		Addr:              s.addr,
		Handler:           traceMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	listener, err := net.Listen("tcp", traceeSrv.Addr)
	if err != nil {
		return fmt.Errorf("start Tracee ingest listener: %w", err)
	}

	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	ingestDone := make(chan error, 1)
	go func() {
		slog.Info("tracee_listener_started", "addr", listener.Addr())
		err := traceeSrv.Serve(listener)
		ingestDone <- err
		cancel()
	}()
	apiMux := http.NewServeMux()

	apiMux.HandleFunc("/events", httputil.CORS(s.handleEventsList))
	apiMux.HandleFunc("/events/query", httputil.CORS(s.handleEventsQuery))
	apiMux.HandleFunc("/health", httputil.CORS(s.handleHealth))
	apiMux.HandleFunc("/stats", httputil.CORS(s.handleStats))
	apiMux.HandleFunc("/components", httputil.CORS(s.handleComponents))
	apiMux.HandleFunc("/k8s-metrics", httputil.CORS(s.handleK8sMetrics))
	apiMux.HandleFunc("/kafka-stats", httputil.CORS(s.handleKafkaStats))

	apiMux.HandleFunc("/alerts", httputil.CORS(s.handleAlerts))

	slog.Info("api_listener_started",
		"component", "tracee-bridge/server",
		"addr", ":8081",
		"mtls", true)

	apiErr := mtls.ListenAuto(ctx, ":8081",
		mtls.RequireServiceExcept(apiMux, []mtls.ServiceType{mtls.Kvisior, mtls.AnomalyDetector}, "/health"),
		mtls.TraceeBridge, true)
	// An API failure or parent cancellation must also drain the ingest listener.
	drain, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	if err := traceeSrv.Shutdown(drain); err != nil {
		slog.Warn("tracee_listener_shutdown_incomplete", "error", err)
	}
	if err := <-ingestDone; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve Tracee ingest: %w", err)
	}
	return apiErr
}
