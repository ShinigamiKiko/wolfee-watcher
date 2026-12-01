package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"github.com/wolfee-watcher/kvisior/internal/push"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func registerInternalRoutes(mux *http.ServeMux, pushH *push.Handler, st *store.Store, transport http.RoundTripper) error {
	secret := os.Getenv("INTERNAL_PUSH_SECRET")
	wrap := pushSecretMiddleware(secret)

	auditReceiver := newAuditReceiver(st)
	auditEvents, auditLog := auditReceiver.Events, auditReceiver.Log
	if target := os.Getenv("KVISIOR_AUDIT_INGEST_URL"); target != "" {
		relay, err := auditRelay(target, secret, transport)
		if err != nil {
			return fmt.Errorf("audit relay: %w", err)
		}
		auditEvents, auditLog = relay, relay
	}

	routes := map[string]http.HandlerFunc{
		"/internal/push/events":             pushH.HandleEvents,
		"/internal/push/audit":              auditEvents,
		"/internal/push/audit-log":          auditLog,
		"/internal/pull/audit-delivery":     auditReceiver.Status,
		"/internal/pull/audit-log-config":   auditLogConfigPull(st),
		"/internal/push/audit-log-nodes":    auditLogNodesPush(st),
		"/internal/push/audit-log-status":   auditLogStatusPush(st),
		"/internal/push/audit-spool-status": auditSpoolStatusPush(st),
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
		"/internal/push/forensic-watch":     pushH.HandleForensicWatch,
		"/internal/pull/forensic":           pushH.HandleForensicDiff,
		"/internal/pull/forensic-watches":   pushH.HandleForensicWatchesPull,
		"/internal/pull/alert-rules":        pushH.HandleAlertRules,
		"/internal/push/logs":               pushH.HandleLogs,
		"/internal/pull/logs":               pushH.HandleLogsPull,
		"/internal/pull/log-cursors":        pushH.HandleLogCursors,
		"/internal/push/snapshot-cache":     pushH.HandleSnapshotCachePush,
		"/internal/pull/snapshot-cache":     pushH.HandleSnapshotCachePull,
		"/internal/pull/integration":        pushH.HandleIntegrationPull,
	}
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
