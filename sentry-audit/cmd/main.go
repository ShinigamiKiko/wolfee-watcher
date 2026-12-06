package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wolfee-watcher/pkg/logging"
	"github.com/wolfee-watcher/pkg/mtls"
	"github.com/wolfee-watcher/sentry-audit/internal/logsource"
	"github.com/wolfee-watcher/sentry-audit/internal/logtail"
	"github.com/wolfee-watcher/sentry-audit/internal/selfregister"
	"github.com/wolfee-watcher/sentry-audit/internal/server"
	"github.com/wolfee-watcher/sentry-audit/internal/store"
	"github.com/wolfee-watcher/sentry-audit/internal/watcher"
	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

const (
	roleWebhook = "webhook"
	roleLogTail = "logtail"

	defaultAuditLog   = "/var/log/kubernetes/audit/audit.log"
	watcherLeaseName  = "sentry-audit-watcher"
	leaseDuration     = 15 * time.Second
	leaseRenewTimeout = 10 * time.Second
	leaseRetryPeriod  = 2 * time.Second

	spoolStatusInterval = 15 * time.Second
)

func parseRoles(v string) map[string]bool {
	roles := map[string]bool{}
	for _, r := range strings.Split(v, ",") {
		if r = strings.ToLower(strings.TrimSpace(r)); r != "" {
			roles[r] = true
		}
	}
	if len(roles) == 0 {
		roles[roleWebhook] = true
	}
	return roles
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envList(key string, fallback []string) []string {
	v, set := os.LookupEnv(key)
	if !set {
		return fallback
	}
	out := []string{}
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func tailPath(node string) string {
	return logtail.PathForNode(envOr("AUDIT_LOG_PATH", defaultAuditLog), os.Getenv("AUDIT_LOG_NODE_PATHS"), node)
}

func reportSpoolStatus(ctx context.Context, kv *webhook.KvisiorForwarder) {
	pod, _ := os.Hostname()
	ticker := time.NewTicker(spoolStatusInterval)
	defer ticker.Stop()
	failed := false
	for {
		body := struct {
			Pod string `json:"pod"`
			webhook.DeliveryStatus
		}{pod, kv.Status()}
		err := kv.Call(ctx, http.MethodPost, "/internal/push/audit-spool-status", body, nil)
		if err != nil && !failed && ctx.Err() == nil {
			slog.Warn("audit_spool_status_report_failed", "component", "sentry-audit/main", "error", err)
		}
		failed = err != nil
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runWatcherWhenLeader(ctx context.Context, client kubernetes.Interface, emit func(webhook.AuditEvent), kv *webhook.KvisiorForwarder) {
	identity, _ := os.Hostname()
	if identity == "" {
		identity = "sentry-audit"
	}
	cfg := leaderelection.LeaderElectionConfig{
		Lock: &resourcelock.LeaseLock{
			LeaseMeta:  metav1.ObjectMeta{Namespace: mtls.Namespace(), Name: watcherLeaseName},
			Client:     client.CoordinationV1(),
			LockConfig: resourcelock.ResourceLockConfig{Identity: identity},
		},
		ReleaseOnCancel: true,
		LeaseDuration:   leaseDuration,
		RenewDeadline:   leaseRenewTimeout,
		RetryPeriod:     leaseRetryPeriod,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(leadCtx context.Context) {
				slog.Info("watcher_leader_acquired", "component", "sentry-audit/main", "identity", identity)
				if kv != nil {
					go logsource.Run(leadCtx, client, mtls.Namespace(), kv)
				}
				if err := watcher.New(client, emit).Run(leadCtx); err != nil && leadCtx.Err() == nil {
					slog.Error("informer_watch_failed", "component", "sentry-audit/main", "error", err)
				}
			},
			OnStoppedLeading: func() {
				slog.Warn("watcher_leader_lost", "component", "sentry-audit/main", "identity", identity)
			},
		},
	}
	for ctx.Err() == nil {
		leaderelection.RunOrDie(ctx, cfg)
		select {
		case <-ctx.Done():
		case <-time.After(leaseRetryPeriod):
		}
	}
}

func main() {
	logging.Setup("sentry-audit")
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	roles := parseRoles(os.Getenv("SENTRY_ROLES"))
	pushURL, secret := os.Getenv("KVISIOR_PUSH_URL"), os.Getenv("INTERNAL_PUSH_SECRET")
	slog.Info("service_starting",
		"component", "sentry-audit/main",
		"webhook", roles[roleWebhook],
		"logtail", roles[roleLogTail],
		"kvisior_push_configured", pushURL != "",
		"internal_secret_configured", secret != "")

	st := store.New()
	var tlsCfg *tls.Config
	var webhookMux http.Handler
	apiMux := http.NewServeMux()
	var tailer *logtail.Tailer
	var auditForwarder *webhook.KvisiorForwarder
	var holder *mtls.CertHolder
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	if os.Getenv("CERT_SERVER_ADDR") != "" {
		var err error
		holder, err = mtls.NewCertHolder(ctx, mtls.SentryAudit)
		if err != nil {
			slog.Error("audit_client_identity_failed", "error", err)
			os.Exit(1)
		}
		transport.TLSClientConfig.GetClientCertificate = holder.GetClientCertificate
	} else if os.Getenv(mtls.EnvCertFile) != "" {
		cert, err := tls.LoadX509KeyPair(os.Getenv(mtls.EnvCertFile), os.Getenv(mtls.EnvKeyFile))
		if err != nil {
			slog.Error("audit_client_identity_failed", "error", err)
			os.Exit(1)
		}
		transport.TLSClientConfig.Certificates = []tls.Certificate{cert}
	}
	defer transport.CloseIdleConnections()

	if roles[roleWebhook] {
		cfg, err := rest.InClusterConfig()
		if err != nil {
			slog.Error("kubernetes_config_failed", "component", "sentry-audit/main", "error", err)
			os.Exit(1)
		}
		client, err := kubernetes.NewForConfig(cfg)
		if err != nil {
			slog.Error("kubernetes_client_failed", "component", "sentry-audit/main", "error", err)
			os.Exit(1)
		}

		dnsNames := mtls.ServiceDNSNames("sentry-audit")
		cert, err := selfregister.LoadOrCreateCert(ctx, client, dnsNames)
		if err != nil {
			slog.Error("tls_cert_setup_failed", "component", "sentry-audit/main", "error", err)
			os.Exit(1)
		}
		if err := selfregister.Register(ctx, client, cert.CAPem); err != nil {
			slog.Error("webhook_register_failed", "component", "sentry-audit/main", "error", err)
			os.Exit(1)
		}
		slog.Info("webhook_registered", "component", "sentry-audit/main", "dns_names", dnsNames)
		tlsCfg = cert.TLSConfig

		h := webhook.NewHandler(st, st)
		capacity := int64(1 << 30)
		if v, err := strconv.ParseInt(os.Getenv("AUDIT_SPOOL_MAX_BYTES"), 10, 64); err == nil && v > 0 {
			capacity = v
		}
		fwd, spoolErr := webhook.NewDurableForwarder(pushURL, secret, envOr("AUDIT_SPOOL_DIR", "/var/lib/sentry-audit/delivery"), capacity, webhook.DiscoveryTransport{Base: transport})
		if spoolErr != nil {
			slog.Error("audit_spool_unavailable", "component", "sentry-audit/main", "error", spoolErr)
			fwd = webhook.NewKvisiorForwarder(pushURL, secret, webhook.DiscoveryTransport{Base: transport})
		}
		auditForwarder = fwd
		if fwd != nil {
			if v, err := strconv.ParseFloat(os.Getenv("AUDIT_SPOOL_SHED_AT"), 64); err == nil && v > 0 && v <= 1 {
				fwd.ShedAt = v
			}
			if v, err := strconv.Atoi(os.Getenv("AUDIT_SPOOL_SHED_PER_ACTOR")); err == nil && v > 0 {
				fwd.ShedPerActor = v
			}
			fwd.WakeOnReachable()
			h.SetForwarder(fwd)
			defer fwd.Close()
			go reportSpoolStatus(ctx, fwd)
		} else {
			slog.Warn("push_forwarder_disabled",
				"component", "sentry-audit/main",
				"reason", "KVISIOR_PUSH_URL unset or invalid")
		}
		go runWatcherWhenLeader(ctx, client, h.Emit, fwd)

		mux := http.NewServeMux()
		mux.HandleFunc("/validate", h.HandlePolicy)
		mux.HandleFunc("/events", h.HandleEvents)
		webhookMux = mux
		apiMux.HandleFunc("/api/events", h.HandleGetEvents)
	}

	if roles[roleLogTail] {
		reader := os.Getenv("AUDIT_READER_SECRET")
		if reader == "" || reader == secret {
			slog.Error("dedicated_audit_reader_secret_required")
			os.Exit(1)
		}
		fwd := webhook.NewLogForwarder(pushURL, reader, webhook.ReaderTransport{Base: transport})
		if fwd == nil {
			slog.Error("logtail_needs_kvisior", "component", "sentry-audit/main",
				"reason", "KVISIOR_PUSH_URL unset or invalid")
			os.Exit(1)
		}
		defer fwd.Close()
		filter := logtail.DefaultFilter()
		filter.DropResources = envList("AUDIT_LOG_DROP_RESOURCES", filter.DropResources)
		filter.DropUsers = envList("AUDIT_LOG_DROP_USERS", filter.DropUsers)
		node := envOr("NODE_NAME", "")
		if node == "" {
			node, _ = os.Hostname()
		}
		path := tailPath(node)
		tailer = logtail.New(path, os.Getenv("AUDIT_LOG_STATE_DIR"), filter, func(deliveryCtx context.Context, records []logtail.Record) error {
			batch := make([]json.RawMessage, 0, len(records))
			for _, rec := range records {
				raw, err := json.Marshal(rec)
				if err != nil {
					return err
				}
				batch = append(batch, raw)
			}
			err := fwd.Send(deliveryCtx, batch)
			if errors.Is(err, webhook.ErrPermanent) {
				return fmt.Errorf("%w: %v", logtail.ErrRejected, err)
			}
			return err
		})
		tailer.Probe = fwd.Reachable
		if d, err := time.ParseDuration(os.Getenv("AUDIT_LOG_POLL_INTERVAL")); err == nil && d >= time.Second {
			tailer.PollInterval = d
		}
		tailDone := make(chan struct{})
		go func() { defer close(tailDone); tailer.Run(ctx) }()
		defer func() { <-tailDone }()
		go tailer.ReportStatus(ctx, node, fwd)
		slog.Info("logtail_started", "component", "sentry-audit/main", "path", path, "node", node)
	}

	apiMux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		status := map[string]any{
			"status":  "ok",
			"service": "sentry-audit",
			"webhook": roles[roleWebhook],
			"logtail": roles[roleLogTail],
			"events":  st.Len(),
		}
		if auditForwarder != nil {
			status["delivery"] = auditForwarder.Status()
		}
		if tailer != nil {
			status["log"] = tailer.Status()
			status["logLines"] = tailer.Stats.Lines.Load()
			status["logSent"] = tailer.Stats.Sent.Load()
			status["logSkipped"] = tailer.Stats.Skipped.Load()
			status["logRejected"] = tailer.Stats.Rejected.Load()
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(status)
	})

	slog.Info("sentry_audit_ready", "component", "sentry-audit/main", "events_persisted_by", "kvisior")
	if err := server.Run(ctx, tlsCfg, webhookMux, apiMux, holder); err != nil {
		slog.Error("service_failed", "component", "sentry-audit/main", "error", err)
		os.Exit(1)
	}
	slog.Info("service_stopped", "component", "sentry-audit/main")
}
