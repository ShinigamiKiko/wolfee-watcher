package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	kafkaconsumer "github.com/wolfee-watcher/kvisior/internal/kafka"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func healthHandler(st *store.Store, consumer *kafkaconsumer.Consumer, detectors map[string]http.Handler, runtimeConsumers map[string]*kafkaconsumer.Consumer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := map[string]any{"status": "ok", "service": "kvisior"}
		degraded := false
		if st != nil || os.Getenv("POSTGRES_DSN") != "" {
			probe, cancel := context.WithTimeout(r.Context(), time.Second)
			ready := st != nil && st.DatabaseReady(probe)
			cancel()
			body["postgres_ready"] = ready
			if !ready {
				degraded = true
				body["status"] = "degraded"
				body["reason"] = "postgres unavailable"
			}
		}
		if consumer != nil {
			malformed, dlqDelivered, dlqFailed := consumer.MalformedStats()
			body["malformed_events"] = malformed
			body["malformed_live_events"] = kafkaconsumer.LiveMalformedCount()
			body["dlq_delivered"] = dlqDelivered
			body["dlq_failed"] = dlqFailed
			body["policy_stale_sec"] = consumer.RulesStaleFor().Seconds()
		}
		var ready, total int

		for _, d := range detectors {
			if reporter, ok := d.(interface{ DeliveryHealth() (bool, map[string]any) }); ok {
				total++
				if ok, _ := reporter.DeliveryHealth(); ok {
					ready++
				}
			}
		}
		if total > 0 {
			body["anomaly_ready"], body["anomaly_total"] = ready, total
			if ready < total {
				body["status"] = "degraded"
				body["reason"] = "anomaly consumer unavailable"
				degraded = true
			}
		}
		active, expected := 0, len(runtimeConsumers)
		agentReady, agentTotal := 0, 0
		agentStats := map[string]any{}
		for cluster, c := range runtimeConsumers {
			if configured, ok, stats := c.AgentHealth(); configured {
				agentTotal++
				if ok {
					agentReady++
				}
				agentStats[cluster] = stats
			}
			if c.RuntimeReady() {
				active++
			}
		}
		if consumer != nil {
			expected++
			if consumer.RuntimeReady() {
				active++
			}
		}
		if expected > 0 {
			body["runtime_ready"], body["runtime_total"] = active, expected
			if active < expected {
				body["status"] = "degraded"
				body["reason"] = "runtime consumer unavailable"
				degraded = true
			}
		}
		if agentTotal > 0 {
			body["agent_ready"], body["agent_total"], body["agent_delivery"] = agentReady, agentTotal, agentStats
			if agentReady < agentTotal {
				body["status"] = "degraded"
				body["reason"] = "agent consumer unavailable"
				degraded = true
			}
		}
		if degraded {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		json.NewEncoder(w).Encode(body)
	}
}

func serve(ctx context.Context, addr string, handler http.Handler) error {
	handler = compressResponses(handler)
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	var tlsServers []*http.Server
	for _, prefix := range []string{"KVISIOR_TLS", "KVISIOR_AUDIT_TLS"} {
		tlsAddr := os.Getenv(prefix + "_ADDR")
		if tlsAddr == "" {
			continue
		}
		certFile, keyFile := os.Getenv(prefix+"_CERT_FILE"), os.Getenv(prefix+"_KEY_FILE")
		if certFile == "" || keyFile == "" {
			return errors.New(prefix + " needs certificate and key files")
		}
		tlsHandler := handler
		listenerTLS := &tls.Config{MinVersion: tls.VersionTLS12}
		if prefix == "KVISIOR_AUDIT_TLS" {
			mux := http.NewServeMux()
			for _, path := range []string{"/internal/push/audit", "/internal/push/audit-log", "/internal/push/audit-log-nodes", "/internal/push/audit-log-status", "/internal/push/audit-spool-status", "/internal/pull/audit-delivery", "/internal/pull/audit-log-config"} {
				mux.Handle(path, handler)
			}
			var err error
			listenerTLS, err = auditListenerTLS("sentry-audit")
			if err != nil {
				return err
			}
			tlsHandler = mux
		}
		tlsSrv := &http.Server{
			Addr:              tlsAddr,
			Handler:           tlsHandler,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
			TLSConfig:         listenerTLS,
		}
		tlsServers = append(tlsServers, tlsSrv)
		go func() {
			slog.Info("tls_listening", "component", "kvisior/main", "addr", tlsAddr)
			if err := tlsSrv.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
				slog.Error("tls_server_failed", "component", "kvisior/main", "error", err)
				os.Exit(1)
			}
		}()
	}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, tlsSrv := range tlsServers {
			_ = tlsSrv.Shutdown(shutdownCtx)
		}
		if err := srv.Shutdown(shutdownCtx); err != nil {
			slog.Error("shutdown_failed", "component", "kvisior/main", "error", err)
		}
	}()

	slog.Info("server_listening", "component", "kvisior/main", "addr", addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	<-stopped
	return nil
}
