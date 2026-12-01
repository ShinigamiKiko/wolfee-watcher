package k8s

import (
	"context"
	"testing"

	"github.com/wolfee-watcher/honey-operator/internal/decoy"
	"k8s.io/client-go/kubernetes/fake"
)

func TestDecoyDoesNotManageNetworkPolicies(t *testing.T) {
	client := fake.NewSimpleClientset()
	m := New(client)
	profile, ok := decoy.Lookup("redis")
	if !ok {
		t.Fatal("redis profile missing")
	}
	rec, err := m.CreateDecoy(context.Background(), "example", "trap", profile)
	if err != nil {
		t.Fatal(err)
	}
	// Even a legacy record with a policy UID must not delete a policy.
	rec.PolicyUID = "existing-policy"
	if err := m.DeleteDecoy(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	for _, action := range client.Actions() {
		if action.GetResource().Resource == "networkpolicies" {
			t.Fatalf("operator must not manage network policies: %s", action.GetVerb())
		}
	}
}
