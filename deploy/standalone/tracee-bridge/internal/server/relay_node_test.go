package server

import (
	"testing"

	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func TestRelayNodePrecedesContainerHostname(t *testing.T) {
	for _, tc := range []struct{ relay, want string }{{"worker-1", "worker-1"}, {"", "workload"}} {
		event := &mapper.UIEvent{ID: "original-id", Node: "workload"}
		item := queueItem{Event: event, NodeName: tc.relay}
		item.enrich(nil)
		if event.Node != tc.want || event.ID != "original-id" {
			t.Fatalf("relay %q: node %q, event ID %q", tc.relay, event.Node, event.ID)
		}
	}
}
