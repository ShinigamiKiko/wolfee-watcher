package store

import (
	"encoding/json"
	"testing"
	"time"
)

func TestVersionedViolationWindow(t *testing.T) {
	ctx, pool, st, id := silenceFixture(t)
	defer pool.Exec(ctx, "DELETE FROM kvisior_violations WHERE cluster_id=$1", id)
	c := st.Cluster(id)
	now := time.Now().UTC().Truncate(time.Microsecond)
	event := func(fp, name, level string, seconds int, want bool) {
		t.Helper()
		ok, err := c.WriteViolationAt(ctx, "syscall", "r", name, level, "ns", "worker", fp, json.RawMessage(`{"id":"`+name+`"}`), now.Add(time.Duration(seconds)*time.Second))
		if err != nil || ok != want {
			t.Fatalf("write %s %s ok=%v err=%v", fp, name, ok, err)
		}
	}
	event("a", "old", "low", -8, true)
	event("b", "next", "low", -6, true)
	event("c", "another", "low", -5, true)
	event("a", "new", "high", -1, true)
	event("a", "old", "low", -8, false)
	event("a", "new", "high", -1, false)
	latest, err := c.LatestViolations(ctx, "syscall", "", 2)
	if err != nil || len(latest) != 2 || latest[0].Fingerprint != "c" || latest[1].Fingerprint != "a" || latest[1].RuleName != "new" || latest[1].Sev != "high" || latest[1].LastSeen == nil || !latest[1].LastSeen.Equal(now.Add(-time.Second)) || !latest[1].Ts.Equal(now.Add(-8*time.Second)) {
		t.Fatalf("invalid result %+v %v", latest, err)
	}
	legacy, err := c.QueryViolations(ctx, "syscall", "", 0, 2)
	if err != nil || len(legacy) != 2 || legacy[0].Fingerprint != "a" || legacy[1].Fingerprint != "b" {
		t.Fatalf("cursor compatibility %+v %v", legacy, err)
	}
	if _, err = c.LatestViolations(ctx, "audit", "", 10); err != nil {
		t.Fatal(err)
	}
}
