package server

import (
	"testing"

	"github.com/wolfee-watcher/tracee-bridge/internal/k8s"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func TestRelayNodePrecedesContainerHostname(t *testing.T) {
	for _, tc := range []struct{ relay, want string }{{"worker-1", "worker-1"}, {"", "workload"}} {
		event := &mapper.UIEvent{EventID: "original-id", Node: "workload"}
		s := Server{podCache: &k8s.PodCache{}}
		s.enrich(queueItem{ev: event, nodeName: tc.relay})
		if event.Node != tc.want || event.EventID != "original-id" {
			t.Fatalf("relay %q: node %q, event ID %q", tc.relay, event.Node, event.EventID)
		}
	}
}
