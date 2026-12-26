package main

import (
	"crypto/subtle"
	"github.com/wolfee-watcher/kvisior/internal/agentwire"
	"github.com/wolfee-watcher/kvisior/internal/auditengine"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/push"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"net/http"
	"strings"
)

func agentHandlers(p *push.Handler, st *store.Store, engine *auditengine.Engine) *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("POST /internal/push/forensic", p.HandleForensicEvents)
	m.HandleFunc("POST /internal/push/forensic-v2", p.HandleForensicEvents)
	m.HandleFunc("POST /internal/push/forensic-watch", p.HandleForensicWatch)
	m.HandleFunc("DELETE /internal/push/forensic-watch", p.HandleForensicWatch)
	receiver := newAuditReceiver(st, engine)
	m.HandleFunc("POST "+agentwire.AuditLogPath, receiver.Log)
	m.HandleFunc("GET /internal/pull/audit-delivery", receiver.Status)
	m.HandleFunc("GET /internal/pull/audit-log-config", auditLogConfigPull(st))
	m.HandleFunc("POST /internal/push/audit-log-status", auditLogStatusPush(st))
	m.HandleFunc("POST /internal/push/audit-log-nodes", auditLogNodesPush(st))
	m.HandleFunc("POST /internal/alert-log", makeAlertLogHandler(st))
	m.HandleFunc("POST /internal/push/honeypot", p.HandleHoneypotEvents)
	m.HandleFunc("POST /internal/push/honeypot-registry", p.HandleHoneypotRegistry)
	m.HandleFunc("POST /internal/push/sensor", p.HandleSensorSnapshot)
	m.HandleFunc("GET /internal/pull/honeypot-registry", p.HandleHoneypotRegistryPull)
	m.HandleFunc("GET /internal/pull/forensic-watches", p.HandleForensicWatchesPull)
	m.HandleFunc("GET /internal/pull/forensic", p.HandleForensicDiff)
	m.HandleFunc("POST /internal/push/scan", p.HandleScan)
	m.HandleFunc("POST /internal/push/audit-run", p.HandleAuditRun)
	m.HandleFunc("POST /internal/push/audit", receiver.Events)
	m.HandleFunc("POST "+agentwire.AuditPolicyInputPath, receiver.Events)
	m.HandleFunc("POST /internal/push/scanner-state", p.HandleScannerStatePush)
	m.HandleFunc("POST /internal/push/histories", p.HandleHistories)
	m.HandleFunc("GET /internal/pull/alert-rules", p.HandleAlertRules)
	m.HandleFunc("GET /internal/pull/scanner-state", p.HandleScannerStatePull)
	m.HandleFunc("GET /internal/pull/integration", p.HandleIntegrationPull)
	return m
}

func registerAgentControl(mux *http.ServeMux, fed *federation, routes http.Handler, keys, auditKeys map[string]string) {
	const prefix = "/internal/cluster-agent"
	mux.HandleFunc(prefix+"/", func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(clusterctx.Header)
		path := strings.TrimPrefix(r.URL.Path, prefix)
		key := keys[id]
		allowed := agentwire.ValidControl(r.Method, path)
		switch r.Method + " " + path {
		case "POST " + agentwire.AuditLogPath, "GET /internal/pull/audit-delivery", "GET /internal/pull/audit-log-config", "POST /internal/push/audit-log-status", "POST /internal/push/audit-log-nodes":
			key = auditKeys[id]
			allowed = true
		}
		if r.TLS == nil || key == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !allowed {
			http.NotFound(w, r)
			return
		}
		ep, err := fed.endpoint(r.Context(), id)
		if err != nil || !ep.enabled {
			http.Error(w, "cluster unavailable", http.StatusServiceUnavailable)
			return
		}
		r = r.WithContext(clusterctx.WithAuthenticatedAgent(r.Context(), id))
		http.StripPrefix(prefix, routes).ServeHTTP(w, r)
	})
}
