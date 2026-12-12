package webhook

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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

func TestSourcePolicyDeliveryWaitsForHubAcknowledgement(t *testing.T) {
	t.Setenv("DELIVERY_SPOOL_DIR", t.TempDir())
	n := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/push/audit-policy-input" {
			t.Errorf("path %s", r.URL.Path)
		}
		n++
		if n == 1 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	f := NewAuditLogForwarder(context.Background(), server.URL, "", nil, true)
	batch := []json.RawMessage{json.RawMessage(`{"id":"test"}`)}
	if f.Forward(batch) == nil {
		t.Fatal("acknowledged failure")
	}
	if err := f.Forward(batch); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(os.Getenv("DELIVERY_SPOOL_DIR"))
	if err != nil || len(files) != 0 {
		t.Fatal("unexpected spool", files, err)
	}
}

func TestAuditSourceRequiresOriginalCompleteResponse(t *testing.T) {
	for _, scenario := range []string{"redirect", "short-body", "fallback"} {
		t.Run(scenario, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/other" || scenario == "fallback" {
					w.WriteHeader(http.StatusOK)
					return
				}
				if scenario == "redirect" {
					http.Redirect(w, r, "/other", http.StatusFound)
					return
				}
				w.Header().Set("Content-Length", "10")
				w.WriteHeader(http.StatusAccepted)
				w.Write([]byte("ok"))
			}))
			defer server.Close()
			f := NewAuditLogForwarder(context.Background(), server.URL, "", nil, true)
			if err := f.Forward([]json.RawMessage{json.RawMessage(`{"id":"test"}`)}); err == nil {
				t.Fatal("accepted invalid acknowledgement")
			}
		})
	}
}
