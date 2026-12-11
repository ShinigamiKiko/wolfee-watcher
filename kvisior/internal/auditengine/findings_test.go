package auditengine

import (
	"encoding/json"
	"testing"
)

func TestSelectedPolicyEventHasOneHistoryRowOnMatchOrReplay(t *testing.T) {
	f := database(t)
	e := f.engine(eachRule())
	e.policyHistoryOnly = true
	ev := event("source-journal")
	ev.Commands = []string{"should-not-be-stored"}
	records := []json.RawMessage{rawEvent(ev)}
	for i := 0; i < 2; i++ {
		if err := e.EvaluateSelected(f.ctx, f.cluster, "events", records); err != nil {
			t.Fatal(err)
		}
	}
	rec, err := json.Marshal(LogRecord{EventUID: ev.ID, Event: ev})
	if err != nil {
		t.Fatal(err)
	}
	if err = e.EvaluateSelected(f.ctx, f.cluster, "log", []json.RawMessage{rec}); err != nil {
		t.Fatal(err)
	}
	f.counts(t, 1, 1, 1)
	var pending, full int
	if err = f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM audit_inbox WHERE cluster_id=$1),
 (SELECT count(*) FROM alerts WHERE cluster_id=$1 AND data::text LIKE '%should-not-be-stored%')`, f.cluster).Scan(&pending, &full); err != nil {
		t.Fatal(err)
	}
	if pending != 0 || full != 0 {
		t.Fatalf("queued records %d, copied bodies %d", pending, full)
	}
}

func TestPolicyHistoryExcludesUnselectedActivities(t *testing.T) {
	f := database(t)
	e := f.engine()
	e.policyHistoryOnly = true
	include := event("selected-without-alert")
	outside := event("outside-policy")
	outside.Resource = "configmaps"
	if err := e.IngestEvents(f.ctx, f.cluster, []json.RawMessage{rawEvent(include), rawEvent(outside)}); err != nil {
		t.Fatal(err)
	}
	f.counts(t, 1, 0, 0)
	var uid string
	if err := f.pool.QueryRow(f.ctx, `SELECT event_uid FROM audit_events WHERE cluster_id=$1`, f.cluster).Scan(&uid); err != nil || uid != include.ID {
		t.Fatal(uid, err)
	}
}
