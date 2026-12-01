package store

import (
	"testing"
	"time"
)

func TestFingerprintSeparatesHostNodes(t *testing.T) {
	now := time.Now()
	a := FingerprintOnNode("rule", "", "", "node-a", now)
	b := FingerprintOnNode("rule", "", "", "node-b", now)
	if a == b {
		t.Fatal("host events on separate nodes share a fingerprint")
	}
	if FingerprintOnNode("rule", "", "", "", now) != Fingerprint("rule", "", "", now) {
		t.Fatal("legacy fingerprint changed when node is missing")
	}
}
