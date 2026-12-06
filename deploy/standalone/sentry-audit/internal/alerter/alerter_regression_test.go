package alerter

import (
	"errors"
	"testing"
	"time"

	alertspkg "github.com/wolfee-watcher/pkg/alerts"

	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

func TestRuleMatchesAppliesNamespaceToConnectEvents(t *testing.T) {
	tests := []struct {
		kind    webhook.EventKind
		checkID string
	}{
		{kind: webhook.EventKindExec, checkID: "exec-pod"},
		{kind: webhook.EventKindAttach, checkID: "attach-pod"},
		{kind: webhook.EventKindPortForward, checkID: "portforward-pod"},
	}

	for _, tc := range tests {
		t.Run(string(tc.kind), func(t *testing.T) {
			rule := auditRule{Namespace: "prod", AuditChecks: []string{tc.checkID}}
			event := webhook.AuditEvent{
				Kind:      tc.kind,
				Resource:  "pods",
				Namespace: "dev",
				Name:      "demo-pod",
			}

			if ruleMatches(rule, event) {
				t.Errorf("rule for namespace %q matched %s event in namespace %q", rule.Namespace, tc.kind, event.Namespace)
			}
		})
	}
}

type retryForwarder struct{ attempts int }

func (f *retryForwarder) Close() {}
func (f *retryForwarder) Send(alertspkg.AlertLog) error {
	f.attempts++
	if f.attempts == 1 {
		return errors.New("queue unavailable")
	}
	return nil
}

func TestDedupStartsAfterQueueAcceptance(t *testing.T) {
	f := &retryForwarder{}
	a := &Alerter{fwd: f, dedup: make(map[string]time.Time), rules: []auditRule{{ID: "r", AuditChecks: []string{"exec-pod"}}}}
	for i := 0; i < 3; i++ {
		a.Evaluate(webhook.AuditEvent{Kind: webhook.EventKindExec})
	}
	if f.attempts != 2 {
		t.Fatalf("got %d attempts, want one failure and one accepted retry", f.attempts)
	}
}
