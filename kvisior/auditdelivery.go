package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/kvisior/internal/auditdelivery"
	"github.com/wolfee-watcher/kvisior/internal/auditengine"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/uibus"
	"golang.org/x/net/netutil"
)

func auditDeliveryWorkers() int {
	value := os.Getenv("KVISIOR_AUDIT_WORKERS")
	if value == "" {
		return 4
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 || n > 32 {
		slog.Error("config_invalid", "component", "kvisior/main", "reason", "KVISIOR_AUDIT_WORKERS must be between 0 and 32")
		os.Exit(1)
	}
	return n
}

func auditInboxLimit() int {
	value := os.Getenv("KVISIOR_AUDIT_INBOX_MAX_PENDING")
	if value == "" {
		return 10000
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 {
		slog.Error("config_invalid", "component", "kvisior/main", "reason", "KVISIOR_AUDIT_INBOX_MAX_PENDING must be positive")
		os.Exit(1)
	}
	return n
}

func positiveEnv(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 {
		slog.Error("config_invalid", "component", "kvisior/main", "key", key, "reason", "must be a positive integer")
		os.Exit(1)
	}
	return n
}

func newAuditReceiver(st *store.Store) *auditdelivery.Receiver {
	receiver := auditdelivery.NewReceiver(st, auditInboxLimit())
	receiver.PerCluster = positiveEnv("KVISIOR_AUDIT_CLUSTER_CONCURRENCY", receiver.PerCluster)
	receiver.BudgetBytes = max(int64(positiveEnv("KVISIOR_AUDIT_RECEIVE_BUDGET_BYTES", int(receiver.BudgetBytes))), auditdelivery.MaxAuditBody)
	return receiver
}

func auditRelay(target, secret string, transport http.RoundTripper) (http.HandlerFunc, error) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || u.Scheme != "https" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("audit receiver URL must be an HTTPS origin")
	}
	if ca := os.Getenv("AUDIT_RELAY_CA_FILE"); ca != "" {
		transport, err = auditRelayTransport(transport, ca)
		if err != nil {
			return nil, err
		}
	}
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.Transport = transport
	director := proxy.Director
	proxy.Director = func(r *http.Request) {
		cluster := clusterctx.ForPush(r)
		director(r)
		r.Host = u.Host
		r.Header.Del("Cookie")
		r.Header.Del("Authorization")
		r.Header.Set("X-Internal-Push-Secret", secret)
		r.Header.Set(clusterctx.Header, cluster)
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		slog.Error("audit_receiver_unavailable", "component", "kvisior/audit-delivery", "error", err)
		http.Error(w, "audit receiver unavailable", http.StatusServiceUnavailable)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		proxy.ServeHTTP(w, r.WithContext(ctx))
	}, nil
}

func runAuditDelivery(ctx context.Context, mode string) error {
	tlsAddr := strings.TrimSpace(os.Getenv("KVISIOR_TLS_ADDR"))
	if mode == "ingest" && tlsAddr == "" {
		return fmt.Errorf("KVISIOR_MODE=ingest requires KVISIOR_TLS_ADDR")
	}
	var servingTLS *tls.Config
	if tlsAddr != "" {
		var err error
		servingTLS, err = auditServingTLS()
		if err != nil {
			return err
		}
	}
	var verifier *auditReaderVerifier
	if mode == "ingest" {
		var err error
		verifier, err = newReaderVerifier()
		if err != nil {
			return err
		}
	}
	if os.Getenv("POSTGRES_DSN") == "" || os.Getenv("INTERNAL_PUSH_SECRET") == "" {
		return fmt.Errorf("audit delivery needs POSTGRES_DSN and INTERNAL_PUSH_SECRET")
	}
	if h, err := strconv.Atoi(os.Getenv("KVISIOR_AUDIT_RETENTION_HOURS")); err == nil && h > 0 {
		store.SetAuditRetention(time.Duration(h) * time.Hour)
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("POSTGRES_DSN"))
	if err != nil {
		return err
	}
	if cfg.MaxConns < 12 {
		cfg.MaxConns = 12
	}
	workers := auditDeliveryWorkers()
	if cfg.MaxConns < int32(workers*2+4) {
		cfg.MaxConns = int32(workers*2 + 4)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	st := store.FromPool(pool)
	if err := st.LoadAuditRetention(ctx); err != nil {
		slog.Warn("audit_retention_unavailable", "component", "kvisior/main", "error", err)
	}
	go st.RunAuditRetentionSync(ctx)
	brokers := []string{}
	if value := os.Getenv("KAFKA_BROKERS"); value != "" {
		brokers = strings.Split(value, ",")
	}
	bus := uibus.New(ctx, hub.New(5000), brokers)
	engine := auditengine.New(st, bus)
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); engine.Run(child) }()
	go func() { defer wg.Done(); auditdelivery.Run(child, st, engine, workers) }()
	defer func() { cancel(); wg.Wait() }()
	receiver := newAuditReceiver(st)
	mux := http.NewServeMux()
	wrap := pushSecretMiddleware(os.Getenv("INTERNAL_PUSH_SECRET"))
	if mode == "ingest" {
		mux.HandleFunc("/internal/push/audit", wrap(receiver.Events))
		mux.HandleFunc("/internal/push/audit-log", verifier.protect(auditReaderSecret(), receiver.Log))
	}
	mux.HandleFunc("/internal/pull/audit-delivery", readerOrPush(os.Getenv("INTERNAL_PUSH_SECRET"), auditReaderSecret(), receiver.Status))
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "kvisior-audit-" + mode})
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		c, stop := context.WithTimeout(r.Context(), time.Second)
		defer stop()
		if err := st.AuditInboxReady(c); err != nil {
			http.Error(w, "audit database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(204)
	})
	addr := os.Getenv("KVISIOR_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	maxConns := positiveEnv("KVISIOR_INGEST_MAX_CONNS", 512)
	listen := func(addr string) (net.Listener, error) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		return netutil.LimitListener(ln, maxConns), nil
	}
	var httpHandler http.Handler = mux
	if mode == "ingest" {
		probes := http.NewServeMux()
		probes.Handle("/health", mux)
		probes.Handle("/ready", mux)
		httpHandler = probes
	}
	server := &http.Server{Addr: addr, Handler: httpHandler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	ln, err := listen(addr)
	if err != nil {
		return err
	}
	servers := []*http.Server{server}
	failures := make(chan error, 2)
	if servingTLS != nil {
		tlsServer := &http.Server{Addr: tlsAddr, TLSConfig: servingTLS, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
		tlsLn, err := listen(tlsAddr)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("audit TLS listen %s: %w", tlsAddr, err)
		}
		servers = append(servers, tlsServer)
		go func() {
			failures <- tlsServer.ServeTLS(tlsLn, "", "")
		}()
	}
	go func() { failures <- server.Serve(ln) }()
	slog.Info("audit_delivery_listening", "component", "kvisior/audit-delivery", "role", mode, "workers", workers, "addr", addr, "max_conns", maxConns)
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-failures:
	}
	shutdown, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdown)
	}
	if serveErr == http.ErrServerClosed {
		serveErr = nil
	}
	return serveErr
}

func auditWorkersForPool(pool *pgxpool.Pool) int {
	workers := auditDeliveryWorkers()
	limit := int((pool.Config().MaxConns - 4) / 2)
	if limit < 1 {
		limit = 1
	}
	if workers > limit {
		slog.Warn("audit_workers_limited", "component", "kvisior/audit-delivery", "limit", limit)
		workers = limit
	}
	return workers
}
