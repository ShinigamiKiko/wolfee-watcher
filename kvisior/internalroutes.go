package main

import (
	"fmt"
	"github.com/wolfee-watcher/kvisior/internal/auditengine"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/push"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func registerInternalRoutes(mux *http.ServeMux, pushH *push.Handler, st *store.Store, engine *auditengine.Engine, transport http.RoundTripper) error {
	secret := os.Getenv("INTERNAL_PUSH_SECRET")
	wrap := pushSecretMiddleware(secret)
	reader := auditReaderSecret()
	identity, err := newReaderVerifier()
	if err != nil {
		return err
	}
	discovery := &auditReaderVerifier{
		discovery: true, client: identity.client, namespace: identity.namespace, cluster: identity.cluster,
		cache: make(map[[32]byte]time.Time),
	}

	auditReceiver := newAuditReceiver(st, engine)
	auditEvents, auditLog := auditReceiver.Events, auditReceiver.Log
	if target := os.Getenv("KVISIOR_AUDIT_INGEST_URL"); target != "" {
		relay, err := auditRelay(target, secret, transport)
		if err != nil {
			return fmt.Errorf("audit relay: %w", err)
		}
		auditEvents = relay
		auditLog, err = auditRelay(target, reader, transport)
		if err != nil {
			return fmt.Errorf("audit log relay: %w", err)
		}
	}

	routes := map[string]http.HandlerFunc{
		"/internal/push/events":             pushH.HandleEvents,
		"/internal/push/audit":              auditSenderOnly(auditEvents),
		"/internal/push/audit-spool-status": auditSenderOnly(auditSpoolStatusPush(st)),
		"/internal/push/sensor":             pushH.HandleSensorSnapshot,
		"/internal/push/anomaly":            pushH.HandleAnomalyEvents,
		"/internal/push/honeypot":           pushH.HandleHoneypotEvents,
		"/internal/push/honeypot-registry":  pushH.HandleHoneypotRegistry,
		"/internal/pull/honeypot-registry":  pushH.HandleHoneypotRegistryPull,
		"/internal/push/scan":               pushH.HandleScan,
		"/internal/push/audit-run":          pushH.HandleAuditRun,
		"/internal/push/histories":          pushH.HandleHistories,
		"/internal/push/scanner-state":      pushH.HandleScannerStatePush,
		"/internal/pull/scanner-state":      pushH.HandleScannerStatePull,
		"/internal/push/forensic":           pushH.HandleForensicEvents,
		"/internal/push/forensic-v2":        pushH.HandleForensicEvents,
		"/internal/push/forensic-watch":     pushH.HandleForensicWatch,
		"/internal/pull/forensic":           pushH.HandleForensicDiff,
		"/internal/pull/forensic-watches":   pushH.HandleForensicWatchesPull,
		"/internal/pull/alert-rules":        pushH.HandleAlertRules,
		"/internal/push/log-file":           pushH.HandleLogFile,
		"/internal/pull/log-file-offset":    pushH.HandleLogFileOffset,
		"/internal/push/logs":               pushH.HandleLogs,
		"/internal/pull/logs":               pushH.HandleLogsPull,
		"/internal/pull/log-cursors":        pushH.HandleLogCursors,
		"/internal/push/snapshot-cache":     pushH.HandleSnapshotCachePush,
		"/internal/pull/snapshot-cache":     pushH.HandleSnapshotCachePull,
		"/internal/pull/integration":        pushH.HandleIntegrationPull,
	}
	mux.HandleFunc("/internal/push/audit-log-nodes", discovery.protect(secret, auditLogNodesPush(st)))
	mux.HandleFunc("/internal/push/audit-log", identity.protect(reader, auditLog))
	mux.HandleFunc("/internal/push/audit-log-status", identity.protect(reader, auditLogStatusPush(st)))
	mux.HandleFunc("/internal/pull/audit-delivery", readerOrPush(secret, reader, auditReceiver.Status))
	mux.HandleFunc("/internal/pull/audit-log-config", readerOrPush(secret, reader, auditLogConfigPull(st)))
	for path, h := range routes {
		mux.HandleFunc(path, wrap(h))
	}

	mux.Handle("/internal/alert-log", internalPushAuth(secret)(makeAlertLogHandler(st)))
	if secret == "" {
		slog.Warn("push_secret_missing", "component", "kvisior/main",
			"reason", "INTERNAL_PUSH_SECRET unset, /internal/push and /internal/alert-log reject every request")
	}
	return nil
}
