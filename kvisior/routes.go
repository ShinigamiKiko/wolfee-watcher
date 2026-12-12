package main

import (
	"encoding/json"
	"net/http"
	"os"

	"github.com/wolfee-watcher/kvisior/internal/apihandler"
	"github.com/wolfee-watcher/kvisior/internal/auditengine"
	"github.com/wolfee-watcher/kvisior/internal/auth"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

var buildVersion = "dev"

func registerVersionRoute(mux *http.ServeMux, authed func(http.Handler) http.Handler) {
	version := os.Getenv("APP_VERSION")
	if version == "" {
		version = buildVersion
	}
	mux.Handle("/v1/version", authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"version": version})
	})))
}

func registerAccountRoutes(mux *http.ServeMux, authMgr *auth.Manager, st *store.Store, authed func(http.Handler) http.Handler) {
	adminMut := func(h http.HandlerFunc) http.Handler {
		return authed(mutationsRequireAdmin(h))
	}
	mux.HandleFunc("/auth/login", authMgr.HandleLogin)
	mux.HandleFunc("/auth/logout", authMgr.HandleLogout)
	mux.HandleFunc("/auth/me", authMgr.HandleMe)
	mux.Handle("/api/auth/change-password", authed(http.HandlerFunc(authMgr.HandleChangePassword)))
	mux.Handle("/api/users", adminMut(authMgr.HandleUsers))
	mux.Handle("/api/users/", adminMut(authMgr.HandleUsersSub))
	mux.Handle("/api/groups", adminMut(authMgr.HandleGroups))
	mux.Handle("/api/groups/", adminMut(authMgr.HandleGroupItem))
	if st != nil {
		mux.Handle("/api/clusters", adminMut(clustersHandler(st)))
		mux.Handle("/api/clusters/", adminMut(clusterItemHandler(st)))
	}
	mux.Handle("/api/tokens", adminMut(authMgr.HandleTokens))
	mux.Handle("/api/tokens/", adminMut(authMgr.HandleTokenItem))
}

func registerStoreRoutes(mux *http.ServeMux, st *store.Store, auditEng *auditengine.Engine, authed func(http.Handler) http.Handler, checks *sensorChecks) {
	adminMut := func(h http.Handler) http.Handler {
		return authed(mutationsRequireAdmin(h))
	}
	apihandler.New(st).Register(mux, adminMut)

	mux.Handle("/scanner/results", authed(imageScansHandler(st)))
	mux.Handle("/scanner/workloads", authed(imageScanWorkloadsHandler(st)))
	mux.Handle("/scanner/histories", authed(imageHistoriesHandler(st)))
	mux.Handle("/audit/runs", authed(auditRunsHandler(st)))

	mux.Handle("/sentry/api/events", authed(auditEventsHandler(st)))
	mux.Handle("/api/audit/rules", adminMut(auditRulesHandler(st, auditEng)))
	mux.Handle(auditRulesPath, adminMut(auditRuleItemHandler(st, auditEng)))
	mux.Handle(auditSilencesPath, adminMut(auditSilencesHandler(st)))
	mux.Handle(auditSilencesPath+"/", adminMut(auditSilenceItemHandler(st)))
	mux.Handle("/v1/audit/silenced", authed(auditSilencedEventsHandler(st)))
	mux.Handle("/v1/audit/events", authed(auditQueryHandler(st)))
	mux.Handle("/v1/audit/summary", authed(auditSummaryHandler(st)))
	mux.Handle("/v1/audit/groups", authed(auditGroupsHandler(st)))
	mux.Handle("/v1/audit/sources", authed(auditSourcesHandler(st)))
	mux.Handle("/api/audit/log-source", adminMut(auditLogSourceHandler(st)))
	mux.Handle("/api/audit/retention", adminMut(auditRetentionHandler(st)))
	mux.Handle("/v1/posture", authed(postureHandler(st, checks)))
	mux.Handle("/api/audit/log-source/test", adminMut(auditLogTestHandler(st)))
	mux.Handle("/api/audit/log-source/proxies", adminMut(auditTrustedProxiesHandler(st)))
	mux.Handle("/sensor/api/forensic/diff/", authed(forensicDiffHandler(st)))
}
