package baseline

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// No SQL worker: inject a blocking writer below and keep mutation tracking on.
func trackedStore(t *testing.T) *Store {
	t.Helper()
	s := New(t.Context(), nil, time.Hour)
	s.pool = &pgxpool.Pool{}
	return s
}

func TestFlushSnapshotsAndSerializesWrites(t *testing.T) {
	s := trackedStore(t)
	now := time.Now()
	s.ProcessExecUpdate("ns", "app", "first", now)
	start := make(chan *BaselineInfo, 1)
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.flush(t.Context(), func(ctx context.Context, key string, b *BaselineInfo) error {
			start <- b
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	before := <-start
	// A Kafka commit cannot pass an in-flight write that took the dirty set.
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := s.Flush(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("barrier returned %v", err)
	}
	changed := make(chan bool, 1)
	go func() {
		s.ProcessExecUpdate("ns", "app", "second", now)
		changed <- s.LockBaseline("ns", "app")
	}()
	select {
	case locked := <-changed:
		if !locked || before.UserLocked || len(before.BaselineBinaries) != 1 {
			t.Fatal("write did not get an isolated snapshot")
		}
	case <-time.After(time.Second):
		t.Fatal("SQL blocked mutation")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	writes := 0
	if err := s.flush(t.Context(), func(_ context.Context, key string, b *BaselineInfo) error {
		writes++
		if key != "ns/app" || !b.UserLocked || len(b.BaselineBinaries) != 2 {
			t.Fatalf("retry snapshot: %+v", b)
		}
		return nil
	}); err != nil || writes != 1 {
		t.Fatalf("writes=%d err=%v", writes, err)
	}
}

func TestFlushRetriesOnlyFailedSnapshots(t *testing.T) {
	s := trackedStore(t)
	for _, k := range []string{"a", "b"} {
		s.ProcessExecUpdate("ns", k, "first", time.Now())
	}
	fault := errors.New("write failed")
	err := s.flush(t.Context(), func(_ context.Context, key string, _ *BaselineInfo) error {
		if key == "ns/a" {
			return fault
		}
		return nil
	})
	if !errors.Is(err, fault) {
		t.Fatalf("flush error=%v", err)
	}
	if _, ok := s.dirty["ns/a"]; !ok || len(s.dirty) != 1 {
		t.Fatalf("pending: %v", s.dirty)
	}
}

func TestDelayedBaselineUsesEventTimeAndIndependentLocks(t *testing.T) {
	s := New(t.Context(), nil, 24*time.Hour)
	if s.LockBaseline("prod", "unknown") {
		t.Fatal("locked missing baseline")
	}
	flow := extEgress("api", "203.0.113.7", 443)
	first := time.Now().Add(-4 * 24 * time.Hour)
	flow.FlowTS = first
	if got := s.ProcessFlowUpdate(t.Context(), flow); got != ResultObserving {
		t.Fatal(got)
	}
	if got := s.ProcessExecUpdate("prod", "api", "in-window", first.Add(23*time.Hour)); got != ResultObserving {
		t.Fatal(got)
	}
	flow.FlowTS = first.Add(24 * time.Hour)
	if got := s.ProcessFlowUpdate(t.Context(), flow); got != ResultKnown {
		t.Fatal(got)
	}
	if got := s.ProcessExecUpdate("prod", "api", "unknown", flow.FlowTS); got != ResultAnomaly {
		t.Fatal(got)
	}
	flow.DstEntity = Entity{Type: EntityDeployment, ID: "prod/new", Name: "new"}
	for range 2 {
		if got := s.ProcessFlowUpdate(t.Context(), flow); got != ResultAnomaly {
			t.Fatalf("new peer reopened source: %v", got)
		}
	}
}

func TestReadBaselineSets(t *testing.T) {
	for _, raw := range []string{"null", "{}"} {
		set, err := decodeSet[Peer]([]byte(raw))
		if err != nil || set == nil {
			t.Fatalf("cannot load %s: %v", raw, err)
		}
	}
	if _, err := decodeSet[Peer]([]byte(`{"bad-key":{}}`)); err == nil {
		t.Fatal("corrupt peers silently reset")
	}
}
