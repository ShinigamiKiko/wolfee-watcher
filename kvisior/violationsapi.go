package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func registerViolationRoutes(mux *http.ServeMux, st *store.Store, authed func(http.Handler) http.Handler) {
	mux.Handle("/v1/violations", authed(mutationsRequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

			if err := st.Cluster(clusterctx.ForRead(r)).SetViolationState(r.Context(), fp, store.StateDismissed, store.StateDismissedDuration); err != nil {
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
			if err := st.Cluster(clusterctx.ForRead(r)).SetViolationState(r.Context(), fp, state, ttl); err != nil {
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
			scope := st.Cluster(clusterctx.ForRead(r))
			latest := r.URL.Query().Get("latest") == "1" && vtype != ""
			var rows []store.ViolationRow
			var err error
			if latest {
				rows, err = scope.LatestViolations(r.Context(), vtype, stateFilter, limit)
			} else {
				rows, err = scope.QueryViolations(r.Context(), vtype, stateFilter, sinceID, limit)
			}
			if err != nil {
				http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"violations": rows, "latest": latest})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))))

	mux.Handle("/v1/violations/record", authed(mutationsRequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		if err := st.Cluster(clusterctx.ForRead(r)).WriteViolations(r.Context(), []store.ViolationWrite{{VType: body.VType, RuleID: body.RuleID, RuleName: body.RuleName, Sev: body.Sev, NS: body.NS, Pod: body.Pod, Fingerprint: body.Fingerprint, Data: body.Data}}); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "violation write failed")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))))
}
