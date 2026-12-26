package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/kvisior/internal/accounts"
	"github.com/wolfee-watcher/kvisior/internal/apihandler"
	"github.com/wolfee-watcher/kvisior/internal/auth"
	"github.com/wolfee-watcher/kvisior/internal/binring"
	"github.com/wolfee-watcher/kvisior/internal/collector"
	"github.com/wolfee-watcher/kvisior/internal/grpcserver"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	kafkaconsumer "github.com/wolfee-watcher/kvisior/internal/kafka"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/kvisior/internal/push"
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/uibus"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/pkg/logging"
	"github.com/wolfee-watcher/pkg/mtls"
	"google.golang.org/grpc/credentials"
)

type backend struct {
	prefix  string
	host    string
	timeout time.Duration
}

var backends = []backend{
	{"/api/", "tracee-bridge.wolfee-watcher.svc.cluster.local:8081", 0},
	{"/scanner/", "scanner-agent.wolfee-watcher.svc.cluster.local:9090", 10 * time.Minute},
	{"/sensor/", "sensor.wolfee-watcher.svc.cluster.local:8080", 5 * time.Minute},
	{"/sentry/", "sentry-audit:8080", 30 * time.Second},
	{"/anomaly/", "anomaly-detector.wolfee-watcher.svc.cluster.local:8080", 0},
	{"/honey/", "honey-operator.wolfee-watcher.svc.cluster.local:9095", 0},
	{"/audit/", "audit-runner.wolfee-watcher.svc.cluster.local:8080", 2 * time.Minute},
}

func main() {
	logging.Setup("kvisior")
	addr := os.Getenv("KVISIOR_ADDR")
	if addr == "" {
		addr = ":8080"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	scheme := "http"
	var baseTransport http.RoundTripper = http.DefaultTransport
	var grpcCreds credentials.TransportCredentials
	var receiverTLS *tls.Config

	if os.Getenv("CERT_SERVER_ADDR") != "" {
		holder, err := mtls.NewCertHolder(ctx, mtls.Kvisior)
		if err != nil {
			log.Fatalf("[kvisior] cert-server: %v", err)
		}
		client, err := mtls.NewSecureClientFromHolder(holder)
		if err != nil {
			log.Fatalf("[kvisior] build mTLS client: %v", err)
		}
		baseTransport = client.Transport
		scheme = "https"

		caPool := x509.NewCertPool()
		caPool.AppendCertsFromPEM(holder.CA())
		tlsCfg := &tls.Config{
			GetCertificate: holder.GetCertificate,
			ClientAuth:     tls.RequireAndVerifyClientCert,
			ClientCAs:      caPool,
			MinVersion:     tls.VersionTLS13,
		}
		receiverTLS = tlsCfg.Clone()
		grpcCreds = credentials.NewTLS(tlsCfg)
		log.Printf("[kvisior] dynamic mTLS enabled via cert-server (https, rotation every 3h)")
	} else {
		certs, err := mtls.TryLoad()
		if err != nil {
			log.Fatalf("[kvisior] load mTLS certs: %v", err)
		}
		if certs != nil {
			secureClient, err := mtls.NewSecureClient(certs)
			if err != nil {
				log.Fatalf("[kvisior] build mTLS client: %v", err)
			}
			baseTransport = secureClient.Transport
			scheme = "https"

			tlsCfg, err := mtls.ServerConfig(certs)
			if err != nil {
				log.Fatalf("[kvisior] build gRPC TLS config: %v", err)
			}
			receiverTLS = tlsCfg.Clone()
			grpcCreds = credentials.NewTLS(tlsCfg)
			log.Printf("[kvisior] static mTLS enabled вЂ” presenting Wolfee-Watcher cert to all backends (https)")
		} else {
			log.Printf("[kvisior] no mTLS certs вЂ” plain HTTP to backends (dev mode)")
		}
	}

	mux := http.NewServeMux()

	anomalyBase := scheme + "://anomaly-detector.wolfee-watcher.svc.cluster.local:8080"
	if v := os.Getenv("KVISIOR_ANOMALY_BASE"); v != "" {
		anomalyBase = v
	}

	sensorBase := scheme + "://sensor.wolfee-watcher.svc.cluster.local:8080"
	if v := os.Getenv("KVISIOR_SENSOR_BASE"); v != "" {
		sensorBase = v
	}

	evHub := hub.New(5000)
	matcher := rules.New()
	mkBkCl := func() *http.Client { return &http.Client{Transport: baseTransport, Timeout: 10 * time.Second} }

	kafkaBrokers := os.Getenv("KAFKA_BROKERS")
	kafkaTopic := os.Getenv("KAFKA_TOPIC")
	if kafkaTopic == "" {
		kafkaTopic = "tracee-events"
	}
	var brokers []string
	if kafkaBrokers != "" {
		brokers = strings.Split(kafkaBrokers, ",")
	}

	uiBus := uibus.New(ctx, evHub, brokers)

	var (
		pgPool *pgxpool.Pool
		st     *store.Store
	)
	if pgDSN := os.Getenv("POSTGRES_DSN"); pgDSN != "" {
		var err error
		pgPool, err = pgxpool.New(ctx, pgDSN)
		if err != nil {
			log.Fatalf("[kvisior] invalid postgres pool configuration: %v", err)
		}
		defer pgPool.Close()
		// When storage is configured, starting without it disables the Kafka
		// consumer permanently. Wait until the database and schema are ready.
		for {
			initCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			st, err = store.NewFromPool(initCtx, pgPool)
			cancel()
			if err == nil {
				break
			}
			log.Printf("[kvisior] postgres store unavailable: %v вЂ” retrying", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
		log.Printf("[kvisior] PostgreSQL connected вЂ” serving /api/* directly from DB")
		evHub.SetJournal(st)
		go st.RunRetention(ctx)
		go alertspkg.RunCleanup(ctx, pgPool)
	} else {
		log.Printf("[kvisior] POSTGRES_DSN not set вЂ” /api/* proxied to tracee-bridge")
	}

	agg := collector.New(
		evHub,
		mkBkCl(), mkBkCl(),
		anomalyBase, sensorBase,
	)
	go agg.Run(ctx)

	binRing := binring.New()
	watchRing := watchring.New(ctx)
	podWatchMgr := podwatch.New(st, watchRing)
	if st != nil {
		if err := podWatchMgr.Load(ctx); err != nil {
			log.Printf("[kvisior] podwatch load: %v", err)
		}
	}
	if len(brokers) > 0 {

		kc, err := kafkaconsumer.New(brokers, kafkaTopic, uiBus, matcher, st, podWatchMgr)
		if err != nil {
			log.Printf("[kvisior] kafka consumer init: %v вЂ” Forensics live feed disabled", err)
		} else {
			go kc.Run(ctx)

			go kafkaconsumer.RunLive(ctx, brokers, kafkaTopic, evHub, binRing, podWatchMgr, matcher)
			go kafkaconsumer.WarmRing(ctx, brokers, kafkaTopic, binRing)
			go kafkaconsumer.WarmWatchRing(ctx, brokers, kafkaTopic, podWatchMgr)
			log.Printf("[kvisior] kafka consumers started: brokers=%v topic=%s (processing group=kvisior-tracee + groupless live feed gated by active policies; binary-exec always streamed for Forensics)", brokers, kafkaTopic)
		}
	} else {
		log.Printf("[kvisior] KAFKA_BROKERS not set вЂ” Forensics live feed disabled")
	}

	grpcAddr := os.Getenv("KVISIOR_GRPC_ADDR")
	if grpcAddr == "" {
		grpcAddr = ":9091"
	}
	if _, err := grpcserver.Start(ctx, grpcAddr, grpcCreds, uiBus, st); err != nil {
		log.Fatalf("[kvisior] grpc: %v", err)
	}

	pushH := push.New(uiBus, st)
	pushWrap := pushSecretMiddleware(os.Getenv("INTERNAL_PUSH_SECRET"))
	mux.HandleFunc("/internal/push/events", pushWrap(pushH.HandleEvents))
	auditAddr := os.Getenv("AUDIT_HTTPS_ADDR")
	auditMux := http.NewServeMux()
	auditEvents := pushWrap(pushH.HandleAuditEvents)
	auditMux.HandleFunc("/internal/push/audit", auditEvents)
	if auditAddr == "" {
		mux.HandleFunc("/internal/push/audit", auditEvents)
	} else {
		mux.HandleFunc("/internal/push/audit", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "use the audit HTTPS listener", http.StatusUpgradeRequired)
		})
	}
	mux.HandleFunc("/internal/push/sensor", pushWrap(pushH.HandleSensorSnapshot))
	mux.HandleFunc("/internal/push/anomaly", pushWrap(pushH.HandleAnomalyEvents))
	mux.HandleFunc("/internal/push/honeypot", pushWrap(pushH.HandleHoneypotEvents))
	mux.HandleFunc("/internal/push/scan", pushWrap(pushH.HandleScan))
	mux.HandleFunc("/internal/push/audit-run", pushWrap(pushH.HandleAuditRun))
	mux.HandleFunc("/internal/push/histories", pushWrap(pushH.HandleHistories))
	mux.HandleFunc("/internal/push/scanner-state", pushWrap(pushH.HandleScannerStatePush))
	mux.HandleFunc("/internal/pull/scanner-state", pushWrap(pushH.HandleScannerStatePull))
	mux.HandleFunc("/internal/push/forensic", pushWrap(pushH.HandleForensicEvents))
	mux.HandleFunc("/internal/push/forensic-watch", pushWrap(pushH.HandleForensicWatch))
	mux.HandleFunc("/internal/push/forensic-v2", pushWrap(pushH.HandleForensicEvents))
	mux.HandleFunc("/internal/push/logs-v3", pushWrap(pushH.HandleLogs))
	mux.HandleFunc("/internal/push/logs-v4", pushWrap(pushH.HandleLogs))
	mux.HandleFunc("/internal/pull/forensic", pushWrap(pushH.HandleForensicDiff))
	alertRules := pushWrap(pushH.HandleAlertRules)
	mux.HandleFunc("/internal/pull/alert-rules", alertRules)
	auditMux.HandleFunc("/internal/pull/alert-rules", alertRules)
	mux.HandleFunc("/internal/push/logs", pushWrap(pushH.HandleLogs))
	mux.HandleFunc("/internal/pull/logs", pushWrap(pushH.HandleLogsPull))
	mux.HandleFunc("/internal/pull/log-cursors", pushWrap(pushH.HandleLogCursors))
	mux.HandleFunc("/internal/push/snapshot-cache", pushWrap(pushH.HandleSnapshotCachePush))
	mux.HandleFunc("/internal/pull/snapshot-cache", pushWrap(pushH.HandleSnapshotCachePull))
	mux.HandleFunc("/internal/pull/integration", pushWrap(pushH.HandleIntegrationPull))
	log.Printf("[kvisior] push endpoints: /internal/push/{events,audit,sensor,anomaly,honeypot,scan,audit-run,histories,scanner-state,forensic,forensic-watch,logs,snapshot-cache}, /internal/pull/{scanner-state,forensic,alert-rules,logs,log-cursors,snapshot-cache} (secret=%v)", os.Getenv("INTERNAL_PUSH_SECRET") != "")

	internalSecret := os.Getenv("INTERNAL_PUSH_SECRET")
	alertLog := internalPushAuth(internalSecret)(makeAlertLogHandler(st))
	mux.Handle("/internal/alert-log", alertLog)
	auditMux.Handle("/internal/alert-log", alertLog)
	if internalSecret != "" {
		log.Printf("[kvisior] alert-log endpoint: POST /internal/alert-log (auth via X-Internal-Push-Secret)")
	} else {
		log.Printf("[kvisior] !!! SECURITY: INTERNAL_PUSH_SECRET unset вЂ” /internal/push/* and " +
			"/internal/alert-log will reject all requests (fail closed). Set INTERNAL_PUSH_SECRET to enable ingestion.")
	}

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok","service":"kvisior"}`))
	})

	if intakeOnly {
		runReceivers(addr, auditAddr, receiverTLS, mux, auditMux)
		return
	}
	secureCookie := os.Getenv("KVISIOR_SECURE_COOKIE") == "true"
	var authMgr *auth.Manager
	if pgPool != nil {
		authMgr = auth.New(accounts.NewStore(pgPool), secureCookie)
	} else {

		authMgr = auth.New(nil, secureCookie)
	}
	authMgr.StartSessionPurge(ctx)

	var summaryCache *forensicSummaryCache
	if st != nil {
		summaryCache = newForensicSummaryCache(st, 30*time.Second)
		go summaryCache.Run(ctx)
	}
	mux.Handle("/v1/stream", authMgr.RequireAuth(evHub))
	mux.Handle("/v1/events", authMgr.RequireAuth(journalEventsHandler(st)))
	mux.Handle("/v1/forensics/watch", authMgr.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", 405)
			return
		}
		q := r.URL.Query()
		if q.Get("ns") == "" || q.Get("pod") == "" {
			http.Error(w, "ns and pod required", 400)
			return
		}
		if st == nil {
			http.Error(w, "storage unavailable", 503)
			return
		}
		active, err := st.WatchActive(r.Context(), q.Get("ns"), q.Get("pod"))
		if err != nil {
			http.Error(w, "watch unavailable", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"active": active})
	})))
	mux.Handle("GET /v1/forensics/pod-stats", authMgr.RequireAuth(podStatsHandler(st)))
	mux.Handle("/v1/forensics/summary", authMgr.RequireAuth(forensicSummaryHandler(summaryCache)))
	mux.Handle("/v1/forensics/events", authMgr.RequireAuth(forensicEventsHandler(st)))
	mux.Handle("/v1/forensics/anomaly-summary", authMgr.RequireAuth(forensicAnomalySummaryHandler(st)))
	mux.Handle("/v1/forensics/anomalies", authMgr.RequireAuth(forensicAnomalyHistoryHandler(st)))
	mux.Handle("/v1/audit/recent", authMgr.RequireAuth(recentAuditEventsHandler(st)))
	mux.Handle("/v1/audit/history", authMgr.RequireAuth(auditHistoryHandler(st)))
	log.Printf("[kvisior] /v1/stream в†’ SSE hub (buf=5000)")

	if kafkaBrokers != "" {
		mux.Handle("/v1/binary-backfill", authMgr.RequireAuth(
			kafkaconsumer.BackfillHandler(binRing),
		))
		log.Printf("[kvisior] /v1/binary-backfill enabled (24h in-memory ring)")
	}

	mux.Handle("/v1/pod-watch", authMgr.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ns := r.URL.Query().Get("ns")
		pod := r.URL.Query().Get("pod")
		if ns == "" || pod == "" {
			http.Error(w, `{"error":"ns and pod required"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			sc, err := podWatchMgr.GetWatch(r.Context(), ns, pod)
			if err != nil {
				if !errors.Is(err, pgx.ErrNoRows) {
					http.Error(w, `{"error":"db error"}`, http.StatusServiceUnavailable)
					return
				}
				sc = []string{}
			}
			if sc == nil {
				sc = []string{}
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"syscalls": sc})
		case http.MethodPut:
			var body struct {
				Syscalls []string `json:"syscalls"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
				return
			}

			if !podwatch.WithinLimits(body.Syscalls) {
				http.Error(w, `{"error":"select up to 6 syscalls, 6 LSM hooks and 6 tracepoints per pod"}`, http.StatusBadRequest)
				return
			}
			if err := podWatchMgr.SetWatch(r.Context(), ns, pod, body.Syscalls); err != nil {
				http.Error(w, `{"error":"db error"}`, http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			if err := podWatchMgr.DeleteWatch(r.Context(), ns, pod); err != nil {
				http.Error(w, `{"error":"db error"}`, http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})))

	mux.Handle("/v1/pod-syscall-events", authMgr.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ns := r.URL.Query().Get("ns")
		pod := r.URL.Query().Get("pod")
		if ns == "" || pod == "" {
			http.Error(w, `{"error":"ns and pod required"}`, http.StatusBadRequest)
			return
		}
		evts := podWatchMgr.GetEvents(ns, pod)
		if evts == nil {
			evts = []json.RawMessage{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"events": evts})
	})))

	mux.Handle("/v1/honeypot-hidden", authMgr.RequireAuth(mutationsRequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
			return
		}
		ns := r.URL.Query().Get("ns")
		name := r.URL.Query().Get("name")
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			if ns == "" || name == "" {
				http.Error(w, `{"error":"ns and name required"}`, http.StatusBadRequest)
				return
			}
			ids, err := st.HiddenHoneypotEvents(r.Context(), ns, name)
			if err != nil {
				http.Error(w, `{"error":"db error"}`, http.StatusInternalServerError)
				return
			}
			if ids == nil {
				ids = []string{}
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"ids": ids})
		case http.MethodPost:
			var body struct {
				NS   string `json:"ns"`
				Name string `json:"name"`
				ID   string `json:"id"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
				return
			}
			if body.NS == "" || body.Name == "" || body.ID == "" {
				http.Error(w, `{"error":"ns, name and id required"}`, http.StatusBadRequest)
				return
			}
			if err := st.HideHoneypotEvent(r.Context(), body.NS, body.Name, body.ID); err != nil {
				http.Error(w, `{"error":"db error"}`, http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))))

	mux.Handle("/v1/honeypot-events", authMgr.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ns := r.URL.Query().Get("ns")
		name := r.URL.Query().Get("name")
		if ns == "" || name == "" {
			http.Error(w, `{"error":"ns and name required"}`, http.StatusBadRequest)
			return
		}
		events, err := st.ListHoneypotEvents(r.Context(), ns, name)
		if err != nil {
			http.Error(w, `{"error":"db error"}`, http.StatusInternalServerError)
			return
		}
		if events == nil {
			events = []json.RawMessage{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"events": events, "total": len(events)})
	})))

	mux.Handle("/v1/violations", authMgr.RequireAuth(mutationsRequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
			return
		}
		switch r.Method {
		case http.MethodDelete:
			fp := r.URL.Query().Get("fp")
			if fp == "" {
				http.Error(w, `{"error":"fp required"}`, http.StatusBadRequest)
				return
			}

			if err := st.SetViolationState(r.Context(), fp, store.StateDismissed, store.StateDismissedDuration); err != nil {
				http.Error(w, `{"error":"delete failed"}`, http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		case http.MethodPost:
			fp := r.URL.Query().Get("fp")
			state := strings.ToUpper(r.URL.Query().Get("state"))
			if fp == "" || (state != store.StateFP && state != store.StateACK && state != store.StateActive) {
				http.Error(w, `{"error":"fp and state=FP|ACK|ACTIVE required"}`, http.StatusBadRequest)
				return
			}
			var ttl time.Duration
			switch state {
			case store.StateFP:
				ttl = store.StateFPDuration
			case store.StateACK:
				ttl = store.StateACKDuration
			}
			if err := st.SetViolationState(r.Context(), fp, state, ttl); err != nil {
				http.Error(w, `{"error":"state update failed"}`, http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		case http.MethodGet:
			vtype := r.URL.Query().Get("type")
			stateFilter := r.URL.Query().Get("state")
			sinceID, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			rows, err := st.QueryViolations(r.Context(), vtype, stateFilter, sinceID, limit)
			if err != nil {
				http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{"violations": rows})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))))

	mux.Handle("/v1/violations/record", authMgr.RequireAuth(mutationsRequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			VType       string          `json:"vtype"`
			RuleID      string          `json:"ruleId"`
			RuleName    string          `json:"ruleName"`
			Sev         string          `json:"sev"`
			NS          string          `json:"ns"`
			Pod         string          `json:"pod"`
			Fingerprint string          `json:"fingerprint"`
			Data        json.RawMessage `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil ||
			body.Fingerprint == "" || (body.VType != "build" && body.VType != "deploy") {
			http.Error(w, `{"error":"vtype (build|deploy) and fingerprint required"}`, http.StatusBadRequest)
			return
		}
		if len(body.Data) == 0 {
			body.Data = json.RawMessage(`{}`)
		}
		st.WriteViolation(r.Context(), body.VType, body.RuleID, body.RuleName, body.Sev, body.NS, body.Pod, body.Fingerprint, body.Data)
		w.WriteHeader(http.StatusNoContent)
	}))))
	mux.HandleFunc("/auth/login", authMgr.HandleLogin)
	mux.HandleFunc("/auth/logout", authMgr.HandleLogout)
	mux.HandleFunc("/auth/me", authMgr.HandleMe)

	adminMut := func(h http.HandlerFunc) http.Handler {
		return authMgr.RequireAuth(mutationsRequireAdmin(http.HandlerFunc(h)))
	}
	mux.Handle("/api/auth/change-password", authMgr.RequireAuth(http.HandlerFunc(authMgr.HandleChangePassword)))
	mux.Handle("/api/users", adminMut(authMgr.HandleUsers))
	mux.Handle("/api/users/", adminMut(authMgr.HandleUsersSub))
	mux.Handle("/api/groups", adminMut(authMgr.HandleGroups))
	mux.Handle("/api/groups/", adminMut(authMgr.HandleGroupItem))
	mux.Handle("/api/tokens", adminMut(authMgr.HandleTokens))
	mux.Handle("/api/tokens/", adminMut(authMgr.HandleTokenItem))

	if st != nil {
		apihandler.New(st).Register(mux, func(h http.Handler) http.Handler {
			return authMgr.RequireAuth(mutationsRequireAdmin(h))
		})
		log.Printf("[kvisior] /api/{policies,acks,alerts} в†’ direct DB; /api/events proxied to tracee-bridge")
	}

	if st != nil {
		mux.Handle("/scanner/results", authMgr.RequireAuth(imageScansHandler(st)))
		mux.Handle("/scanner/histories", authMgr.RequireAuth(imageHistoriesHandler(st)))
		mux.Handle("/audit/runs", authMgr.RequireAuth(auditRunsHandler(st)))

		mux.Handle("/sentry/api/events", authMgr.RequireAuth(auditEventsHandler(st)))
		mux.Handle("/sensor/api/forensic/diff/", authMgr.RequireAuth(forensicDiffHandler(st)))
		log.Printf("[kvisior] /scanner/{results,histories}, /audit/runs, /sentry/api/events, /sensor/api/forensic/diff в†’ direct DB; other /scanner/*, /audit/*, /sentry/*, /sensor/* proxied")
	}

	registerBackendProxies(mux, scheme, baseTransport, authMgr)

	registerStaticUI(mux)
	runReceivers(addr, auditAddr, receiverTLS, mux, auditMux)
}

func runReceivers(addr, auditAddr string, receiverTLS *tls.Config, mux, auditMux *http.ServeMux) {
	if auditAddr != "" {
		if receiverTLS == nil {
			log.Fatal("[kvisior] audit HTTPS requires a serving certificate")
		}
		// These handlers authenticate the shared push secret. The reader needs
		// only the public CA, including on control-plane nodes.
		receiverTLS.ClientAuth = tls.NoClientCert
		srv := &http.Server{
			Addr:              auditAddr,
			Handler:           auditMux,
			TLSConfig:         receiverTLS,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			if err := srv.ListenAndServeTLS("", ""); err != nil {
				log.Fatalf("[kvisior] audit HTTPS: %v", err)
			}
		}()
	}

	log.Printf("[kvisior] listening on %s", addr)
	if err := http.ListenAndServe(addr, compressResponses(mux)); err != nil {
		log.Fatalf("[kvisior] %v", err)
	}
}
