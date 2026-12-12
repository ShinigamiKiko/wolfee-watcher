package auditengine

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/wolfee-watcher/pkg/auditrules"
)

func TestFlatPolicyStagesAndAdmission(t *testing.T) {
	for _, order := range []string{"admission-first", "reader-first", "reader-only", "unknown-first"} {
		t.Run(order, func(t *testing.T) {
			f := database(t)
			rule := eachRule()
			rule.Spec.Kinds = []string{auditrules.KindExec}
			e := f.engine(rule)
			e.policyHistoryOnly = true
			ev := event("admission-1")
			ev.Kind = auditrules.KindExec
			ev.Commands = []string{"never-persist-this"}
			adm := rawEvent(ev)
			send := func(raw json.RawMessage) {
				t.Helper()
				if err := e.EvaluateSelected(f.ctx, f.cluster, "events", []json.RawMessage{raw}); err != nil {
					t.Fatal(err)
				}
			}
			logged := func(stage string, known bool) json.RawMessage {
				m := map[string]any{"source": "audit-log", "id": "auditlog:one", "auditID": "one", "timestamp": ev.Timestamp,
					"kind": ev.Kind, "resource": ev.Resource, "user": ev.User, "name": ev.Name, "namespace": ev.Namespace,
					"stage": stage, "outcomeKnown": known, "allowed": false}
				if order != "reader-only" {
					m["eventUid"] = ev.ID
				}
				if stage == "ResponseComplete" {
					m["completedAt"] = ev.Timestamp.Add(time.Second)
				}
				if known {
					m["statusCode"] = 101
				}
				raw, _ := json.Marshal(m)
				return raw
			}
			if order == "admission-first" {
				send(adm)
			}
			start := logged("ResponseStarted", order == "reader-first")
			send(start)
			if order == "unknown-first" {
				send(adm)
			}
			end := logged("ResponseComplete", true)
			send(end)
			if order == "reader-first" {
				send(adm)
			}
			send(start)
			send(end)
			f.counts(t, 1, 1, 1)
			var origin string
			var allowed, clean bool
			var code int
			if err := f.pool.QueryRow(f.ctx, `SELECT origin,allowed,data->>'commands' IS NULL,(data->>'statusCode')::int FROM audit_events WHERE cluster_id=$1`, f.cluster).Scan(&origin, &allowed, &clean, &code); err != nil {
				t.Fatal(err)
			}
			expected := "both"
			if order == "reader-only" {
				expected = "apilog"
			}
			if !allowed || !clean || code != 101 || origin != expected {
				t.Fatalf("allowed %t clean %t status %d origin %s", allowed, clean, code, origin)
			}
		})
	}
}
