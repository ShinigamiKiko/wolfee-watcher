package alerter

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	alertspkg "github.com/wolfee-watcher/pkg/alerts"
)

func (a *Alerter) emit(r deployRule, namespace, workload, checkID, detail string) {
	fp := strings.Join([]string{"dep", r.ID, namespace, workload, checkID}, "|")
	now := time.Now().UTC()
	if !a.reserve(fp, now) {
		return
	}
	name := r.Name
	if name == "" {
		name = r.ID
	}
	ns := namespace
	if ns == "" {
		ns = "—"
	}
	slog.Warn("deploy_detected", "component", "sensor/alerter", "rule", name, "ns", ns, "workload", workload, "detail", detail)
	payload, _ := json.Marshal(map[string]any{
		"namespace": namespace,
		"workload":  workload,
		"check":     checkID,
	})

	var id [32]byte
	rand.Read(id[:])
	alert := alertspkg.AlertLog{
		DeliveryID:  hex.EncodeToString(id[:]),
		Timestamp:   now,
		DetType:     "Deploy",
		Source:      sourceTag,
		RuleID:      r.ID,
		RuleName:    name,
		Severity:    r.Sev,
		Namespace:   namespace,
		Target:      workload,
		Detail:      detail,
		Persist:     true,
		Fingerprint: fp,
		Data:        payload,
	}
	if err := a.fwd.Enqueue(alert); err != nil {
		slog.Error("deploy_alert_admission_failed", "component", "sensor/alerter", "delivery_id", alert.DeliveryID, "error", err)
		a.reportUndelivered([]alertspkg.AlertLog{alert})
	}
}
