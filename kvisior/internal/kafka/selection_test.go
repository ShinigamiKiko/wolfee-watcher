package kafka

import (
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"testing"
)

func TestSelection(t *testing.T) {
	m := rules.New()
	ev := map[string]interface{}{"syscall": "connect", "namespace": "prod", "pod": "api"}
	selected := func() bool { return shouldStoreRuntimeEvent("connect", false, len(m.Match(ev)) > 0) }
	if selected() {
		t.Fatal("unselected syscall must remain only in Kafka")
	}
	if !shouldStoreRuntimeEvent("execve", false, false) {
		t.Fatal("binary execution must be stored")
	}
	if !shouldStoreRuntimeEvent("connect", true, false) {
		t.Fatal("forensic watch must be stored")
	}
	m.Replace([]rules.Rule{{ID: "r", Syscall: "connect", Namespace: "other"}})
	if selected() {
		t.Fatal("nonmatching policy must not select event")
	}
	m.Replace([]rules.Rule{{ID: "r", Syscall: "connect", Namespace: "prod"}})
	if !selected() {
		t.Fatal("matching policy must select event")
	}
}

func TestInvalidRuntimeEventRequiresQuarantine(t *testing.T) {
	for _, raw := range []string{`not-json`, `null`, `[]`, `{"ts":"not-a-timestamp"}`} {
		if _, err := decodeRuntimeEvent([]byte(raw)); err == nil {
			t.Errorf("%s must not advance offset without quarantine", raw)
		}
	}
	if _, err := decodeRuntimeEvent([]byte(`{"id":"a","syscall":"execve","ts":"2026-11-29T00:00:00Z"}`)); err != nil {
		t.Fatal(err)
	}
}
