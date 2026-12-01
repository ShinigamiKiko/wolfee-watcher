//go:build linux

package alerts

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestDiskQueueRecoversUndeliveredAfterRestart(t *testing.T) {
	t.Setenv("DELIVERY_SPOOL_DIR", t.TempDir())
	var attempts atomic.Int64
	q := NewPushQueue[int]("recover", 1, 2, 1, time.Millisecond, 20*time.Millisecond,
		func(context.Context, []int) bool { attempts.Add(1); return false })
	for i := 0; i < 8; i++ {
		if err := q.Push(i); err != nil {
			t.Fatal(err)
		}
	}
	q.Close()
	if q.Len() != 8 || q.Dropped() != 0 {
		t.Fatalf("retained=%d dropped=%d", q.Len(), q.Dropped())
	}
	if attempts.Load() < 2 {
		t.Fatal("durable delivery must continue beyond the legacy attempt limit")
	}
	got := make(chan int, 8)
	recovered := NewPushQueue[int]("recover", 1, 2, 1, time.Millisecond, time.Second,
		func(_ context.Context, batch []int) bool {
			for _, v := range batch {
				got <- v
			}
			return true
		})
	defer recovered.Close()
	for want := 0; want < 8; want++ {
		select {
		case value := <-got:
			if value != want {
				t.Fatalf("got %d, want %d", value, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("recovery stalled")
		}
	}
}

func TestDiskQueueReportsPersistenceFailure(t *testing.T) {
	t.Setenv("DELIVERY_SPOOL_DIR", t.TempDir())
	q := NewPushQueue[int]("failure", 1, 1, 1, time.Millisecond, time.Millisecond,
		func(context.Context, []int) bool { return false })
	// Simulate storage disappearing without mutating live queue configuration.
	if err := os.Rename(q.spool.dir, q.spool.dir+".offline"); err != nil {
		t.Fatal(err)
	}
	if err := q.Push(42); err == nil {
		t.Fatal("must not acknowledge a failed disk write")
	}
	q.Close()
}
