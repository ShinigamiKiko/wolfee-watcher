package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDurableForwarderWaitsForPreviousWriter(t *testing.T) {
	t.Setenv("KVISIOR_URL", "http://localhost")
	dir := t.TempDir()
	first, err := NewDurableForwarder(context.Background(), dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	release := time.AfterFunc(50*time.Millisecond, first.Close)
	defer release.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	next, err := NewDurableForwarder(ctx, dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
}

func TestDurableForwarderRetriesUnacknowledgedBatch(t *testing.T) {
	var online atomic.Bool
	var calls atomic.Int32
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var payload struct{ Alerts []AlertLog }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || len(payload.Alerts) != 1 {
			t.Errorf("unexpected payload: %+v %v", payload, err)
		}
		if online.Load() {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusFound)
	}))
	defer edge.Close()
	t.Setenv("KVISIOR_URL", edge.URL)
	f, err := NewDurableForwarder(context.Background(), t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	alert := AlertLog{DeliveryID: strings.Repeat("a", 64), Timestamp: time.Now().UTC()}
	if err := f.Enqueue(alert); err != nil {
		t.Fatal(err)
	}
	waitSpool(t, f.spool, func(s SpoolStatus) bool { return s.Pending == 1 && s.LastError != "" })
	online.Store(true)
	waitSpool(t, f.spool, func(s SpoolStatus) bool { return s.Pending == 0 })
	if calls.Load() < 2 || f.SpoolStatus().DeadFiles != 0 {
		t.Fatalf("unexpected acknowledgment or quarantine: calls=%d status=%+v", calls.Load(), f.SpoolStatus())
	}
}
