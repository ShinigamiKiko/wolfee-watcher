package main

import (
	"testing"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/store"
)

func TestBlockPolicyAuditSource(t *testing.T) {
	now := time.Now()
	old := now.Add(-time.Hour)
	quiet := store.AuditLogNode{TailState: "reading", TailSeenAt: &now}
	noFile := store.AuditLogNode{TailState: "no-file", TailSeenAt: &now}
	for _, tt := range []struct {
		name  string
		nodes []store.AuditLogNode
		want  string
	}{
		{"no reader", nil, "disconnected"},
		{"stale path", []store.AuditLogNode{{APIServer: true, AuditEnabled: true, DetectedAt: &now, DetectedPath: "/new/audit.log", TailPath: "/old/audit.log", TailState: "reading", TailSeenAt: &now}}, "unconfirmed"},
		{"readable without hits", []store.AuditLogNode{quiet}, "connected"},
		{"missing file", []store.AuditLogNode{noFile}, "disconnected"},
		{"mixed nodes", []store.AuditLogNode{quiet, noFile}, "partial"},
		{"stale heartbeat", []store.AuditLogNode{{TailState: "reading", TailSeenAt: &old}}, "unconfirmed"},
		{"audit disabled with leftover file", []store.AuditLogNode{{APIServer: true, DetectedAt: &now, TailState: "reading", TailSeenAt: &now}}, "disconnected"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := blockPolicySource(tt.nodes, now); got != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}
