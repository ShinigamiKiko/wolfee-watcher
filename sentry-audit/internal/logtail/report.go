package logtail

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

// ReportStatus publishes the reader's health even when no events match a policy.
func (tailer *Tailer) ReportStatus(ctx context.Context, node string, kv *webhook.KvisiorForwarder) {
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	type report struct {
		Node string `json:"node"`
		Status
		ProbeDone   string `json:"probeDone,omitempty"`
		ProbeOK     bool   `json:"probeOk"`
		ProbeDetail string `json:"probeDetail,omitempty"`
	}
	failed, answered := false, ""
	body := report{Node: node}
	for {
		body.Status = tailer.Status()
		for attempt := 0; attempt < 2; attempt++ {
			var reply struct {
				Probe string `json:"probe"`
			}
			err := kv.Call(ctx, http.MethodPost, "/internal/push/audit-log-status", body, &reply)
			if err != nil && !failed && ctx.Err() == nil {
				slog.Warn("audit_log_status_report_failed", "component", "sentry-audit/main", "error", err)
			}
			failed = err != nil
			if err != nil {
				break // Retry the same result with the next heartbeat.
			}
			if body.ProbeDone != "" {
				answered = body.ProbeDone
				body = report{Node: node, Status: tailer.Status()}
			}
			if reply.Probe == "" || reply.Probe == answered {
				break
			}
			body = report{Node: node, Status: tailer.Status(), ProbeDone: reply.Probe}
			body.ProbeOK, body.ProbeDetail = Probe(ctx, body.Path)
			slog.Info("audit_log_probe", "component", "sentry-audit/main", "ok", body.ProbeOK, "detail", body.ProbeDetail)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
