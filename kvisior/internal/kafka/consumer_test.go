package kafka

import (
	"testing"

	"github.com/wolfee-watcher/kvisior/internal/rules"
)

func TestShouldPersistRuntimeEvent(t *testing.T) {
	tests := []struct {
		name    string
		syscall string
		watched bool
		policy  bool
		want    bool
	}{
		{name: "execve is always persisted", syscall: "execve", want: true},
		{name: "execveat is always persisted", syscall: "execveat", want: true},
		{name: "selected watch event is persisted", syscall: "security_file_open", watched: true, want: true},
		{name: "policy match is persisted", syscall: "connect", policy: true, want: true},
		{name: "unselected event is not persisted", syscall: "security_file_open", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldPersistRuntimeEvent(tt.syscall, tt.watched, tt.policy); got != tt.want {
				t.Fatalf("shouldPersistRuntimeEvent(%q, %v) = %v, want %v", tt.syscall, tt.watched, got, tt.want)
			}
		})
	}
}

func TestPolicySelectionUsesEnabledRuleAndFilters(t *testing.T) {
	matcher := rules.New()
	event := map[string]any{"syscall": "connect", "namespace": "prod", "pod": "api"}
	selected := func() bool { return shouldPersistRuntimeEvent("connect", false, len(matcher.Match(event)) > 0) }
	if selected() {
		t.Fatal("syscall without a policy must stay out of PostgreSQL")
	}
	matcher.Replace([]rules.Rule{{ID: "r", Syscall: "connect", Namespace: "other"}})
	if selected() {
		t.Fatal("policy namespace filter must be respected")
	}
	disabled := false
	matcher.Replace([]rules.Rule{{ID: "r", Syscall: "connect", Namespace: "prod", Enabled: &disabled}})
	if selected() {
		t.Fatal("disabled policy must not select the event")
	}
	matcher.Replace([]rules.Rule{{ID: "r", Syscall: "connect", Namespace: "prod"}})
	if !selected() {
		t.Fatal("matching enabled policy must select the event")
	}
}
