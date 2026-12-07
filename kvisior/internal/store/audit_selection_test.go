package store

import (
	"testing"
	"time"

	"github.com/wolfee-watcher/pkg/auditrules"
)

func TestAuditPolicyScope(t *testing.T) {
	at := time.Now()
	selection := AuditSelection{{Namespace: "prod", Checks: []string{"pod-create"}, ActiveFrom: at}}
	ev := auditrules.Event{Kind: "create", Resource: "pods", Namespace: "prod", Timestamp: at}
	if !selection.Includes(&ev) || AuditSelection(nil).Includes(&ev) {
		t.Fatal("expected only active policy to admit event")
	}
	ev.Namespace = "dev"
	if selection.Includes(&ev) {
		t.Fatal("namespace outside policy")
	}
	ev.Namespace = "prod"
	ev.Timestamp = at.Add(-time.Nanosecond)
	if selection.Includes(&ev) {
		t.Fatal("backlog predates activation")
	}
}
