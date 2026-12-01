package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/store"
)

type fakeSummaryReader struct {
	items   []store.ForensicSummary
	err     error
	calls   atomic.Int64
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (f *fakeSummaryReader) ForensicSummaries(ctx context.Context) ([]store.ForensicSummary, error) {
	f.calls.Add(1)
	if f.started != nil {
		f.once.Do(func() { close(f.started) })
	}
	if f.release != nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-f.release:
		}
	}
	return f.items, f.err
}

func TestSummaryCachePrewarmMakesFirstResponseAvailable(t *testing.T) {
	c := newForensicSummaryCache(&fakeSummaryReader{items: []store.ForensicSummary{{Namespace: "prod", Pod: "api", Count: 7}}}, 30*time.Second)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := c.Get(context.Background())
	if err != nil || len(got) != 1 || got[0].Count != 7 {
		t.Fatalf("prewarm left the cache empty: %v, %+v", err, got)
	}
}

func TestSummaryCacheServesStaleWhileRefreshing(t *testing.T) {
	reader := &fakeSummaryReader{
		items:   []store.ForensicSummary{{Namespace: "prod", Pod: "api", Count: 9}},
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	c := newForensicSummaryCache(reader, 30*time.Second)
	c.items = []store.ForensicSummary{{Namespace: "prod", Pod: "api", Count: 7}}
	c.ready = true
	c.fresh = time.Now().Add(-time.Minute)

	got, err := c.Get(context.Background())
	if err != nil || len(got) != 1 || got[0].Count != 7 {
		t.Fatalf("stale summary was not returned immediately: %v, %+v", err, got)
	}
	select {
	case <-reader.started:
	case <-time.After(time.Second):
		t.Fatal("background refresh did not start")
	}
	if _, err := c.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reader.calls.Load() != 1 {
		t.Fatalf("concurrent refreshes = %d, want 1", reader.calls.Load())
	}
	close(reader.release)
	deadline := time.Now().Add(time.Second)
	for {
		got, err = c.Get(context.Background())
		if err == nil && got[0].Count == 9 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("refreshed summary was not installed")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSummaryCacheRefreshFailurePreservesLastSummary(t *testing.T) {
	c := newForensicSummaryCache(&fakeSummaryReader{err: errors.New("postgres unavailable")}, 30*time.Second)
	c.items = []store.ForensicSummary{{Namespace: "prod", Pod: "api", Count: 7}}
	c.ready = true
	c.fresh = time.Now()
	if err := c.Refresh(context.Background()); err == nil {
		t.Fatal("refresh error was not propagated")
	}
	got, err := c.Get(context.Background())
	if err != nil || len(got) != 1 || got[0].Count != 7 {
		t.Fatalf("last summary was lost after refresh failure: %v, %+v", err, got)
	}
}
