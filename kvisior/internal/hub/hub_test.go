package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sample(cluster, typ string) Event {
	return Event{Cluster: cluster, Type: typ, Data: json.RawMessage(`{"test":1}`)}
}
func readEvent(t *testing.T, ch <-chan Event) Event {
	t.Helper()
	select {
	case e, ok := <-ch:
		if !ok {
			t.Fatal("subscription terminated")
		}
		return e
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for event")
	}
	return Event{}
}
func TestFilterBeforeQueueAndReplay(t *testing.T) {
	h := New(5000)
	for i := 0; i < 600; i++ {
		h.Publish(sample("blue", "tracee_event"))
	}
	h.Publish(sample("red", "sensor_snapshot"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, _ := h.subscribe(ctx, streamFilter{cluster: "red", refs: true, markReplay: true})
	for i := 0; i < 500; i++ {
		h.Publish(sample("blue", "tracee_event"))
	}
	h.Publish(sample("red", "violation"))
	h.Publish(sample("red", "sensor_snapshot"))
	if e := readEvent(t, ch); e.Type != "sensor_snapshot_ref" || !e.Replay || string(e.Data) != "{}" {
		t.Fatalf("bad replay %+v", e)
	}
	if e := readEvent(t, ch); e.Type != "violation" || e.Replay || e.Cluster != "red" {
		t.Fatalf("bad live notification %+v", e)
	}
	if e := readEvent(t, ch); e.Type != "sensor_snapshot_ref" || e.Replay {
		t.Fatalf("bad live snapshot %+v", e)
	}
	if string(h.Latest("sensor_snapshot")[0].Data) != "{\"test\":1}" {
		t.Fatal("original snapshot modified")
	}
}
func TestAuditOnlyAndSkipReplay(t *testing.T) {
	h := New(5000)
	h.Publish(sample("red", "audit_event"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, _ := h.subscribe(ctx, streamFilter{cluster: "red", auditOnly: true, skipReplay: true})
	for i := 0; i < 500; i++ {
		h.Publish(sample("red", "tracee_event"))
	}
	h.Publish(sample("red", "audit_event_update"))
	if e := readEvent(t, ch); e.Type != "audit_event_update" {
		t.Fatalf("wrong event %+v", e)
	}
}
func TestCapacityReturns503BeforeHandshake(t *testing.T) {
	h := New(5000)
	for i := 0; i < maxClients; i++ {
		h.clients[&subscriber{}] = struct{}{}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/v1/stream?cluster=red", nil))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Fatalf("response %d %v", w.Code, w.Header())
	}
}

type onFlush struct {
	*httptest.ResponseRecorder
	initial func()
}

func (w *onFlush) Flush() {
	if w.initial != nil {
		fn := w.initial
		w.initial = nil
		fn()
	}
	w.ResponseRecorder.Flush()
}
func TestSlowClientGetsResyncAndDisconnect(t *testing.T) {
	h := New(5000)
	w := &onFlush{httptest.NewRecorder(), func() {
		for i := 0; i < 600; i++ {
			h.Publish(sample("red", "violation"))
		}
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/v1/stream?cluster=red", nil).WithContext(ctx))
	if !strings.Contains(w.Body.String(), "event: resync\n") || ctx.Err() != nil {
		t.Fatalf("missing overflow signal: %s", w.Body.String())
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.clients) != 0 {
		t.Fatal("stale subscription after overflow")
	}
}
