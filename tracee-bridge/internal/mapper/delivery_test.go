package mapper

import (
	"encoding/json"
	"testing"
)

func TestSourceIdentityPreservesDistinctPortsAndRetries(t *testing.T) {
	e := &TraceeEvent{Timestamp: 123456789, HostName: "node-1", PodName: "app", PodNamespace: "kube-system", EventName: "connect", Args: []TraceeArg{{Name: "port", Value: 80}}}
	first := Map(e)
	if first == nil {
		t.Fatal("source event must survive namespace filtering")
	}
	if Map(e).ID != first.ID {
		t.Fatal("retry changed source identity")
	}
	e.Args[0].Value = 443
	if Map(e).ID == first.ID {
		t.Fatal("different ports must remain distinct")
	}
	var source TraceeEvent
	if err := json.Unmarshal(first.Source, &source); err != nil || source.Args[0].Name != "port" {
		t.Fatal("original event not retained", err)
	}
	e.HostName = "node-2"
	if Map(e).ID == first.ID {
		t.Fatal("nodes must have separate identities")
	}
}
