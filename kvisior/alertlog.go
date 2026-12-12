package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/store"
	alertspkg "github.com/wolfee-watcher/pkg/alerts"
)

type alertLogReq = alertspkg.AlertLog

func makeAlertLogHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		handleAlertLog(st, w, r)
	}
}

func handleAlertLog(st *store.Store, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	const maxBody = 4 << 20
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		http.Error(w, "read error", http.StatusServiceUnavailable)
		return
	}
	if len(body) > maxBody {
		http.Error(w, "alert batch too large", http.StatusRequestEntityTooLarge)
		return
	}
	alerts, ok := decodeAlertLog(body)
	if !ok {
		http.Error(w, "invalid alert payload", http.StatusBadRequest)
		return
	}
	for _, alert := range alerts {
		if strings.EqualFold(strings.TrimSpace(alert.Source), "block-policy") || strings.HasPrefix(alert.Fingerprint, "block-policy:") {
			http.Error(w, "reserved audit alert identity", http.StatusForbidden)
			return
		}
	}
	cl := clusterctx.ForPush(r)
	if cl == "" {
		cl = store.DefaultCluster
	}
	name := st.ClusterDisplayName(r.Context(), cl)
	persist := make([]store.IncomingAlert, 0, len(alerts))
	for i := range alerts {
		req := &alerts[i]
		// Identity belongs to the authenticated push context, never the JSON body.
		req.ID = 0
		if req.Timestamp.IsZero() {
			req.Timestamp = time.Now().UTC()
		}
		req.Timestamp = req.Timestamp.UTC()
		req.ClusterID, req.ClusterName = cl, name
		if req.Persist {
			persist = append(persist, store.IncomingAlert{
				DeliveryID: req.DeliveryID,
				Timestamp:  req.Timestamp,
				Source:     req.Source, DetType: req.DetType,
				RuleID: req.RuleID, RuleName: req.RuleName, Severity: req.Severity,
				Namespace: req.Namespace, Target: req.Target, Syscall: req.Syscall,
				Detail: req.Detail, Fingerprint: req.Fingerprint, Data: req.Data,
			})
		}
	}
	var inserted []bool
	if len(persist) > 0 {
		if st == nil {
			http.Error(w, "alert storage unavailable", http.StatusServiceUnavailable)
			return
		} else {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			st.EnsureClusterCached(cl)
			inserted, err = st.Cluster(cl).InsertPolicyAlertsOnce(ctx, persist)
			if err != nil {
				if store.IsDataError(err) {
					http.Error(w, "invalid alert value", http.StatusBadRequest)
					return
				}
				slog.Error("alerts_persist_failed", "component", "kvisior/alert-log", "count", len(persist), "error", err)
				http.Error(w, `{"error":"persist failed"}`, http.StatusInternalServerError)
				return
			}
		}
	}
	// A later bad member must not cause earlier alerts to be logged twice
	// when the consumer isolates a rejected batch.
	for i, idx := 0, 0; i < len(alerts); i++ {
		req := alerts[i]
		if req.Persist {
			saved := inserted[idx]
			idx++
			if req.Source == "sensor" && req.DeliveryID != "" && !saved {
				continue
			}
		}
		logAlert(req)
	}
	w.WriteHeader(http.StatusNoContent)
}

// Distinguish an invalid batch from a historical single object. Decoding
// a bad wrapper as a single alert would silently acknowledge every member.
func decodeAlertLog(body []byte) ([]alertLogReq, bool) {
	var wrapper struct {
		Alerts json.RawMessage `json:"alerts"`
	}
	if json.Unmarshal(body, &wrapper) != nil || bytes.Equal(bytes.TrimSpace(body), []byte("null")) {
		return nil, false
	}
	rows := []json.RawMessage{body}
	if wrapper.Alerts != nil {
		if json.Unmarshal(wrapper.Alerts, &rows) != nil || rows == nil {
			return nil, false
		}
	}
	out := make([]alertLogReq, len(rows))
	for i, raw := range rows {
		if len(raw) == 0 || bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &out[i]) != nil {
			return nil, false
		}
		a := &out[i]
		if a.Source != "sensor" || a.DeliveryID == "" {
			continue
		}
		if len(a.DeliveryID) != 64 || a.Timestamp.IsZero() {
			return nil, false
		}
		for _, ch := range a.DeliveryID {
			if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
				return nil, false
			}
		}
	}
	return out, true
}

func logAlert(req alertLogReq) {
	alertspkg.LogSecurityAlert(context.Background(), "kvisior/alert-log", req)
}
