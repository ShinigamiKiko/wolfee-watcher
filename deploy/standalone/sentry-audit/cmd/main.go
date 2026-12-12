package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wolfee-watcher/pkg/logging"
	"github.com/wolfee-watcher/sentry-audit/internal/alerter"
	"github.com/wolfee-watcher/sentry-audit/internal/auditlog"
	"github.com/wolfee-watcher/sentry-audit/internal/server"
	"github.com/wolfee-watcher/sentry-audit/internal/store"
	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

func main() {
	logging.Setup("sentry-audit")
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	pushURL := os.Getenv("KVISIOR_PUSH_URL")
	caFile := os.Getenv("KVISIOR_CA_FILE")
	var pushTransport http.RoundTripper
	var err error
	if pushURL != "" {
		pushTransport, err = webhook.NewDeliveryTransport(pushURL, caFile)
		if err != nil {
			slog.Error("audit_push_tls_config", "error", err)
			os.Exit(1)
		}
	}
	if os.Getenv("AUDIT_LOG_READER") == "true" {
		fwd := webhook.NewAuditLogForwarder(ctx, pushURL, os.Getenv("INTERNAL_PUSH_SECRET"), pushTransport, os.Getenv("AUDIT_POLICY_RELAY") == "true")
		if fwd == nil {
			slog.Error("audit_reader_forwarder_required")
			os.Exit(1)
		}
		reader := &auditlog.Reader{Path: os.Getenv("AUDIT_LOG_PATH"), StateDir: os.Getenv("AUDIT_LOG_STATE_DIR"), Forwarder: fwd, StartAtEnd: os.Getenv("AUDIT_LOG_START_AT_END") == "true"}
		if err := reader.Run(ctx); err != nil {
			slog.Error("audit_reader_failed", "error", err)
			os.Exit(1)
		}
		return
	}

	slog.Info("service_starting",
		"component", "sentry-audit/main",
		"kvisior_push_configured", os.Getenv("KVISIOR_PUSH_URL") != "",
		"internal_secret_configured", os.Getenv("INTERNAL_PUSH_SECRET") != "")

	cert, err := tls.LoadX509KeyPair("/etc/sentry-webhook/tls.crt", "/etc/sentry-webhook/tls.key")
	if err != nil {
		slog.Error("webhook_keypair_unavailable", "error", err)
		os.Exit(1)
	}
	webhookTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}

	st := store.New()

	var alertTransport http.RoundTripper
	if endpoint := os.Getenv("KVISIOR_URL"); endpoint != "" {
		alertTransport, err = webhook.NewDeliveryTransport(endpoint, caFile)
		if err != nil {
			slog.Error("alert_delivery_tls_config", "error", err)
			os.Exit(1)
		}
	}
	al := alerter.New(ctx, alertTransport)

	h := webhook.NewHandler(st, st)
	h.SetEvaluator(al)
	fwd := webhook.NewKvisiorForwarder(pushURL, os.Getenv("INTERNAL_PUSH_SECRET"), pushTransport)
	if fwd != nil {
		h.SetForwarder(fwd)
		slog.Info("push_forwarder_enabled",
			"component", "sentry-audit/main",
			"target", "kvisior")
	} else {
		slog.Warn("push_forwarder_disabled",
			"component", "sentry-audit/main",
			"reason", "KVISIOR_PUSH_URL unset or invalid")
	}

	// A busy spool must not make the kubelet health request walk the PVC.
	var delivery atomic.Value
	if fwd != nil {
		go func() {
			tick := time.NewTicker(15 * time.Second)
			defer tick.Stop()
			for {
				st := fwd.Stats()
				if st.Error != "" {
					st.Error = "queue stats unavailable"
				}
				delivery.Store(st)
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		}()
	}
	webhookMux := http.NewServeMux()
	webhookMux.HandleFunc("/validate", h.HandlePolicy)
	webhookMux.HandleFunc("/events", h.HandleEvents)

	apiMux := http.NewServeMux()
	apiMux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"status":   "ok",
			"service":  "sentry-audit",
			"pg":       false,
			"events":   st.Len(),
			"delivery": delivery.Load(),
		})
	})
	apiMux.HandleFunc("/api/events", h.HandleGetEvents)

	slog.Info("sentry_audit_ready",
		"component", "sentry-audit/main",
		"mode", "stateless",
		"events_persisted_by", "kvisior")
	if err := server.Run(ctx, webhookTLS, webhookMux, apiMux); err != nil {
		slog.Error("service_failed", "component", "sentry-audit/main", "error", err)
		os.Exit(1)
	}

	if fwd != nil {
		fwd.Close()
	}
	al.Close()
	slog.Info("service_stopped", "component", "sentry-audit/main")
}
