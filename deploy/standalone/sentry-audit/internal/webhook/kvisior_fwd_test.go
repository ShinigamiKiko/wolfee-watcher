package webhook

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestKvisiorForwarderAllowsSlowFullBatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(6 * time.Second):
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	}))
	defer server.Close()

	forwarder := NewKvisiorForwarder(server.URL, "", nil)
	defer forwarder.Close()
	event := json.RawMessage(`{"id":"event"}`)
	events := make([]json.RawMessage, fwdMaxBatch)
	for i := range events {
		events[i] = event
	}

	if ok := forwarder.deliverBatch(context.Background(), [][]json.RawMessage{events}); !ok {
		t.Fatal("deliverBatch() = false for a six-second full batch, want true")
	}
}
