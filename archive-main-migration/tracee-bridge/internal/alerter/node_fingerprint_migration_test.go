package alerter

import (
	"testing"

	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func TestFingerprintDistinguishesHostNodes(t *testing.T) {
	a := &mapper.UIEvent{Node: "node-a", Syscall: "connect"}
	b := &mapper.UIEvent{Node: "node-b", Syscall: "connect"}
	if eventFingerprint("rule", a) == eventFingerprint("rule", b) {
		t.Fatal("host alerts from different nodes must not suppress one another")
	}
}
