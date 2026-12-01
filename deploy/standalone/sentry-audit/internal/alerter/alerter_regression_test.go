package alerter

import (
	"testing"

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
