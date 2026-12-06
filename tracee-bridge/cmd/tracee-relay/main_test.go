package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wolfee-watcher/pkg/alerts"
)

func TestTruncatedBridgeResponseKeepsBatchForRetry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	if deliverBatch(context.Background(), srv.Client(), srv.URL, []json.RawMessage{json.RawMessage(`{}`)}, nil) {
		t.Fatal("incomplete bridge response acknowledged the source batch")
	}
}

func TestCaptureBatchBoundaries(t *testing.T) {
	var input strings.Builder
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&input, "{\"id\":%d}\n", i)
	}
	// One oversized line can be accepted on its own by the bridge.
	large := "{\"value\":\"" + strings.Repeat("x", batchBytes) + "\"}"
	input.WriteString(large)
	seen := 0
	err := capture(strings.NewReader(input.String()), func(batch []json.RawMessage) error {
		if len(batch) > batchEvents {
			t.Fatalf("batch contains %d records", len(batch))
		}
		for _, line := range batch {
			if seen == 300 {
				if len(batch) != 1 || string(line) != large {
					t.Fatal("large record not isolated and preserved")
				}
			} else if string(line) != fmt.Sprintf("{\"id\":%d}", seen) {
				t.Fatalf("wrong record at %d", seen)
			}
			seen++
		}
		return nil
	})
	if err != nil || seen != 301 {
		t.Fatalf("capture returned %v after %d records", err, seen)
	}
}

func TestRejectedBatchIsolatesOnlyBadEvent(t *testing.T) {
	var delivered []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []json.RawMessage
		if json.NewDecoder(r.Body).Decode(&batch) != nil {
			t.Fatal("invalid batch")
		}
		for _, item := range batch {
			if strings.Contains(string(item), `"bad"`) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
		}
		for _, item := range batch {
			delivered = append(delivered, string(item))
		}
	}))
	defer srv.Close()
	batch := []json.RawMessage{[]byte(`{"id":"good"}`), []byte(`{"id":"bad"}`)}
	var quarantined int
	if !deliverBatch(context.Background(), srv.Client(), srv.URL, batch, func(raw []byte, reason string) error { quarantined++; return nil }) {
		t.Fatal("delivery should succeed after quarantining the bad record")
	}
	if len(delivered) != 1 || quarantined != 1 {
		t.Fatalf("delivered=%v quarantined=%d", delivered, quarantined)
	}
	if deliverBatch(context.Background(), srv.Client(), srv.URL, batch, func([]byte, string) error { return errors.New("disk unavailable") }) {
		t.Fatal("must not acknowledge when quarantine fails")
	}
}

func TestBridgeOutageSurvivesRelayRestart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DELIVERY_SPOOL_DIR", dir)
	var online atomic.Bool
	received := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !online.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var batch []json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Error(err)
			return
		}
		received <- string(batch[0])
	}))
	defer srv.Close()
	newQueue := func() *alerts.DiskSpool {
		q, err := newSourceQueue(dir, srv.Client(), srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	q := newQueue()
	if err := q.EnqueueBatch(context.Background(), []byte(`[{"id":"outage"}]`)); err != nil {
		t.Fatal(err)
	}
	q.Close()
	if q.Status().Pending == 0 {
		t.Fatal("outage lost the pending batch")
	}
	online.Store(true)
	q2 := newQueue()
	defer q2.Close()
	select {
	case got := <-received:
		if got != `{"id":"outage"}` {
			t.Fatal(got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("event not delivered after recovery")
	}
}

func TestInvalidRecordQuarantinedBeforeContinuing(t *testing.T) {
	dir := t.TempDir()
	var delivered []string
	err := captureWithQuarantine(context.Background(), strings.NewReader("{\"id\":1}\ninvalid\n{\"id\":2}\n"), func(batch []json.RawMessage) error {
		for _, raw := range batch {
			delivered = append(delivered, string(raw))
		}
		return nil
	}, func(raw []byte, reason string) error { return quarantineRecord(dir, raw, reason) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(delivered, ",") != `{"id":1},{"id":2}` {
		t.Fatalf("unexpected delivery: %v", delivered)
	}
	files, err := filepath.Glob(filepath.Join(dir, "tracee-quarantine", "*.raw"))
	if err != nil || len(files) != 1 {
		t.Fatalf("quarantine files: %v %v", files, err)
	}
	got, err := os.ReadFile(files[0])
	if err != nil || string(got) != "invalid" {
		t.Fatalf("quarantine content: %q %v", got, err)
	}
}

func TestCaptureIdleFlush(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	received := make(chan string, 1)
	finished := make(chan error, 1)
	go func() {
		finished <- capture(r, func(batch []json.RawMessage) error {
			received <- string(batch[0])
			return nil
		})
	}()
	fmt.Fprintln(w, "{\"id\":1}")
	select {
	case got := <-received:
		if got != "{\"id\":1}" {
			t.Fatal(got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("single event stalled behind idle input")
	}
	w.Close()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}
