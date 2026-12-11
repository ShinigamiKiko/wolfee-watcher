package auditengine

import (
	"encoding/json"
	"testing"
)

func TestFindingsOnlyRetainsNoJournalRowsOnMatchOrReplay(t *testing.T) {
	f := database(t)
	e := f.engine(eachRule())
	e.findingsOnly = true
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
	f.counts(t, 0, 1, 1)
	var pending, full int
	if err = f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM audit_inbox WHERE cluster_id=$1),
 (SELECT count(*) FROM alerts WHERE cluster_id=$1 AND data::text LIKE '%should-not-be-stored%')`, f.cluster).Scan(&pending, &full); err != nil {
		t.Fatal(err)
	}
	if pending != 0 || full != 0 {
		t.Fatalf("queued records %d, copied bodies %d", pending, full)
	}
}
