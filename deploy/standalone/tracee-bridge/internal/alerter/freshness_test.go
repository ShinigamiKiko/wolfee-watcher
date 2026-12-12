package alerter

import (
	"context"
	"testing"
	"time"
)

func TestFailedRuleRefreshDoesNotCoverNewRecords(t *testing.T) {
	a := &Alerter{changed: make(chan struct{})}
	now := time.Now()
	a.install(nil, now.Add(-time.Second))
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if a.WaitForRules(canceled, now) == nil {
		t.Fatal("stale empty rules covered a new record")
	}
	if err := a.refresh(canceled); err == nil {
		t.Fatal("expected canceled refresh to fail")
	}
	if a.Ready() || a.WaitForRules(canceled, now.Add(-time.Minute)) == nil {
		t.Fatal("failed refresh allowed alerts to commit")
	}
	a.install(nil, time.Now())
	if err := a.WaitForRules(canceled, now); err != nil {
		t.Fatal("new snapshot did not unblock consumer", err)
	}
}
