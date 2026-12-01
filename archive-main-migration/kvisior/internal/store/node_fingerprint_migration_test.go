package store

import "testing"

func TestFingerprintDistinguishesHostNodes(t *testing.T) {
	a := Fingerprint("cluster", "rule", "", "", "node-a")
	b := Fingerprint("cluster", "rule", "", "", "node-b")
	if a == b {
		t.Fatal("the same host event on different nodes must have distinct fingerprints")
	}
	if a != Fingerprint("cluster", "rule", "", "", "node-a") {
		t.Fatal("fingerprint must be stable")
	}
	if Fingerprint("cluster", "rule", "", "") != Fingerprint("cluster", "rule", "", "", "") {
		t.Fatal("legacy fingerprints should remain stable for unknown nodes")
	}
}
