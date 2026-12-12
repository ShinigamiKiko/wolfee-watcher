package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/accounts"
	"github.com/wolfee-watcher/kvisior/internal/auditdelivery"
	"github.com/wolfee-watcher/kvisior/internal/auditengine"
	"github.com/wolfee-watcher/kvisior/internal/auth"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/collector"
	"github.com/wolfee-watcher/kvisior/internal/edgeproxy"
	"github.com/wolfee-watcher/kvisior/internal/grpcserver"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	kafkaconsumer "github.com/wolfee-watcher/kvisior/internal/kafka"
	"github.com/wolfee-watcher/kvisior/internal/podindex"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/kvisior/internal/push"
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"github.com/wolfee-watcher/kvisior/internal/sourcejournal"
	"github.com/wolfee-watcher/kvisior/internal/uibus"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
	"github.com/wolfee-watcher/pkg/logging"
	"github.com/wolfee-watcher/pkg/mtls"
)

func fatal(msg string, args ...any) {
	slog.Error(msg, append([]any{"component", "kvisior/main"}, args...)...)
	os.Exit(1)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	logging.Setup("kvisior")
	if err := validateSingleDatabase(); err != nil {
		fatal("postgres_config_invalid", "error", err)
	}
	clusterctx.Init()
	addr := envOr("KVISIOR_ADDR", ":8080")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if os.Getenv("KVISIOR_MODE") == "audit-journal-reader" {
		if err := sourcejournal.Serve(ctx, os.Getenv("NODE_NAME")); err != nil {
			fatal("audit_journal_failed", "error", err)
		}
		return
	}
	if clusterctx.Mode() == "edge-proxy" {
		if err := edgeproxy.Run(ctx, addr, os.Getenv("KVISIOR_UPSTREAM_ADDR")); err != nil {
			fatal("edge_proxy_failed", "error", err)
		}
		return
	}
	if mode := os.Getenv("KVISIOR_MODE"); mode == "ingest" || mode == "audit-worker" {
		if err := runAuditDelivery(ctx, mode); err != nil {
			fatal("audit_delivery_failed", "error", err)
		}
		return
	}

	backendCfg, err := setupBackendTLS(ctx)
	if err != nil {
		fatal("mtls_setup_failed", "error", err)
	}
	scheme, baseTransport := backendCfg.scheme, backendCfg.transport

	anomalyBase := envOr("KVISIOR_ANOMALY_BASE", scheme+"://"+mtls.ServiceHost("anomaly-detector", 8080))
	sensorBase := envOr("KVISIOR_SENSOR_BASE", scheme+"://"+mtls.ServiceHost("sensor", 8080))
	backendClient := func() *http.Client { return &http.Client{Transport: baseTransport, Timeout: 10 * time.Second} }

	evHub := hub.New(5000)
	matcher := rules.New()

	kafkaTopic := envOr("KAFKA_TOPIC", "tracee-events")
	var brokers []string
	if v := os.Getenv("KAFKA_BROKERS"); v != "" {
		brokers = strings.Split(v, ",")
	}
	uiBus := uibus.New(ctx, evHub, brokers)

	if clusterctx.Mode() == "federated-proxy" {
		if err := serveFederatedProxy(ctx, addr, backendCfg); err != nil {
			fatal("federated_proxy_failed", "error", err)
		}
		return
	}
	pgPool, st, err := openStore(ctx)
	if err != nil {
		fatal("postgres_config_invalid", "error", err)
	}
	if pgPool != nil {
		defer pgPool.Close()
	}
	if clusterctx.Hub() && st == nil {
		fatal("config_invalid", "reason", "hub mode needs POSTGRES_DSN")
	}

	readerKeys := map[string]string{}
	detectors := map[string]http.Handler{}

	auditEng := auditengine.NewPolicyEngine(st, uiBus)
	if st != nil {
		go auditEng.Run(ctx)
		if os.Getenv("KVISIOR_AUDIT_INGEST_URL") == "" {
			go auditdelivery.Run(ctx, st, auditEng, auditWorkersForPool(pgPool))
		}
	}

	secureCookie := os.Getenv("KVISIOR_SECURE_COOKIE") == "true"
	var authMgr *auth.Manager
	if pgPool != nil {
		authMgr = auth.New(accounts.NewStore(pgPool), secureCookie)
	} else {
		authMgr = auth.New(nil, secureCookie)
	}
	authMgr.StartSessionPurge(ctx)

	fed := newFederation(st)
	fed.register(ctx)
	authed := fed.requireAuth(authMgr)

	agg := collector.New(evHub, backendClient(), backendClient(), anomalyBase, sensorBase, st)
	if !clusterctx.Hub() {
		go agg.Run(ctx)
	}

	watchRing := watchring.New(ctx)
	podWatchMgr := podwatch.New(st.Cluster(clusterctx.Local()), watchRing)
	if st != nil && !clusterctx.Hub() {
		if err := podWatchMgr.Load(ctx); err != nil {
			slog.Warn("podwatch_load_failed", "component", "kvisior/main", "error", err)
			go whenDatabaseReady(ctx, podWatchMgr.Load, func() { slog.Info("podwatch_loaded", "component", "kvisior/main") })
		}
	}

	var policyConsumer *kafkaconsumer.Consumer
	if len(brokers) > 0 {
		kc, err := kafkaconsumer.New(brokers, kafkaTopic, uiBus, matcher, st, podWatchMgr)
		if err != nil {
			slog.Error("kafka_consumer_failed", "component", "kvisior/main", "error", err)
		} else {
			policyConsumer = kc
			go kc.Run(ctx)
			go kafkaconsumer.RunLive(ctx, brokers, kafkaTopic, evHub, podWatchMgr, matcher)
			go kafkaconsumer.WarmWatchRing(ctx, brokers, kafkaTopic, podWatchMgr)
			slog.Info("kafka_consumers_started", "component", "kvisior/main", "brokers", brokers, "topic", kafkaTopic)
		}
	} else {
		slog.Info("kafka_disabled", "component", "kvisior/main", "reason", "KAFKA_BROKERS not set")
	}

	if clusterctx.Hub() {
		slog.Info("grpc_push_disabled", "component", "kvisior/main")
	} else if _, err := grpcserver.Start(ctx, envOr("KVISIOR_GRPC_ADDR", ":9091"), backendCfg.grpcCreds, uiBus, evHub, auditEng, st); err != nil {
		fatal("grpc_server_failed", "error", err)
	}

	mux := http.NewServeMux()

	pushH := push.New(uiBus, evHub, auditEng, st)
	pods := podindex.New(podIndexKeep)
	pushH.SetPodIndex(ctx, pods)
	go runPodIndex(ctx, evHub, pods)
	if err := registerInternalRoutes(mux, pushH, st, auditEng, baseTransport); err != nil {
		fatal("internal_routes_failed", "error", err)
	}

	edgeWatches := map[string]*podwatch.Manager{}
	runtimeConsumers := map[string]*kafkaconsumer.Consumer{}
	agentKeys := map[string]string{}
	auditKeys := map[string]string{}
	agentRoutes := agentHandlers(pushH, st, auditEng)
	if path := os.Getenv("KVISIOR_KAFKA_EDGES_FILE"); path != "" {
		if !clusterctx.Hub() || len(brokers) > 0 {
			fatal("edge_kafka_config_invalid", "reason", "requires hub mode without local brokers")
		}
		if err := kafkaconsumer.RunEdges(ctx, path, uiBus, st, pgPool, detectors, readerKeys, agentRoutes, agentKeys, auditKeys, edgeWatches, runtimeConsumers); err != nil {
			fatal("edge_kafka_config_invalid", "error", err)
		}
	}
	registerAgentControl(mux, fed, agentRoutes, agentKeys, auditKeys)
	if len(readerKeys) > 0 {
		registerAnomalyReader(mux, fed, detectors, readerKeys)
	}
	registerVersionRoute(mux, authed)
	var checks *sensorChecks
	if clusterctx.Hub() {
		checks = &sensorChecks{changed: make(chan struct{}, 1)}
	}
	if st != nil && (checks == nil || len(edgeWatches) > 0) {
		go runPosture(ctx, st, evHub, checks)
	}
	queueClusters := map[string]bool{}
	for id := range edgeWatches {
		queueClusters[id] = true
		go fed.watchSensor(ctx, id, evHub, checks)
	}
	mux.Handle("/v1/stream", authed(fed.queueRoute(queueClusters, evHub)))
	registerForensicRoutes(mux, st, podWatchMgr, authed, fed, queueClusters, edgeWatches)
	registerHoneypotRoutes(mux, st, authed)
	registerViolationRoutes(mux, st, authed)
	registerAccountRoutes(mux, authMgr, st, authed)
	registerBlockPolicies(mux, st, authed, fed, queueClusters)
	drainTerminals := registerPodTerminal(ctx, mux, authMgr, fed)
	defer drainTerminals()
	if st != nil {
		registerStoreRoutes(mux, st, auditEng, authed, checks)
	}
	registerBackendProxies(mux, scheme, baseTransport, authed, fed, detectors)
	mux.HandleFunc("/health", healthHandler(st, policyConsumer, detectors, runtimeConsumers))

	ui, err := uiHandler()
	if err != nil {
		fatal("ui_embed_failed", "error", err)
	}
	mux.Handle("/", ui)

	if err := serve(ctx, addr, mux); err != nil {
		fatal("server_failed", "error", err)
	}
	slog.Info("server_stopped", "component", "kvisior/main")
}
