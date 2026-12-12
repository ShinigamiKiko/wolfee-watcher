package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// This fixture represents the on-disk JSONB format before the receipt change.
// Do not use the current writer to construct it: that would skip the upgrade path.
func TestRuntimeReceiptJSONBCutover(t *testing.T) {
	dsn := os.Getenv("AUDIT_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable migrated PostgreSQL")
	}
	ctx, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	cluster := fmt.Sprintf("receipt-test-%d", time.Now().UnixNano())
	at := time.Now().UTC().Truncate(5 * time.Minute).Add(-10 * time.Minute)
	open := func(t *testing.T) *Scoped {
		t.Helper()
		st, err := NewFromPool(ctx, pool)
		if err != nil {
			t.Fatal(err)
		}
		st.runtimeGroupCutover.Store(&at)
		return st.Cluster(cluster)
	}
	c := open(t)
	if err := c.s.EnsureCluster(ctx, cluster); err != nil {
		t.Fatal(err)
	}

	event := func(t *testing.T, id string, offset int) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"event_id": id, "ts": at.Add(time.Duration(offset) * time.Second),
			"namespace": "test", "pod": "worker", "podUID": "uid", "containerId": "cid",
			"syscall": "read", "process": "worker", "cmdline": "input",
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	t.Run("mixed legacy and current receipts", func(t *testing.T) {
		key := runtimeGroupKey(at, "read", "input", "worker", "cid")
		receipts := map[string]any{"count": 2}
		for _, id := range []string{"old-a", "old-b"} {
			receipts[fmt.Sprintf("%x", sha256.Sum256([]byte("tracee/event/v1:"+id)))] = true
		}
		legacy, err := json.Marshal(receipts)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pool.Exec(ctx, `INSERT INTO binary_exec_events
   (cluster_id,event_hash,event_id,ts,ns,pod,pod_uid,container,process,cmdline,data,seen_receipts)
   VALUES ($1,$2,'old-a',$3,'test','worker','uid','cid','worker','input',
    $4::jsonb||jsonb_build_object('forensicGroup',$2::text,'repeatCount',2,'firstSeen',$5::timestamptz,'ts',$3::timestamptz),$6::jsonb)`,
			cluster, key, at.Add(30*time.Second), event(t, "old-a", 20), at.Add(20*time.Second), legacy)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := c.PersistSelectedRuntimeEvent(ctx, event(t, "old-b", 30)); err != nil || len(out) != 0 {
			t.Fatalf("legacy replay published %s: %v", out, err)
		}

		// Race the same new delivery against both older JSONB receipts. Every
		// unique new receipt must advance the total once even when it arrives late.
		const n = 12
		type result struct {
			update json.RawMessage
			err    error
		}
		start := make(chan struct{})
		results := make(chan result, 4*n)
		for i := range n {
			raw := event(t, fmt.Sprint("new-", i), i*4)
			for _, in := range []json.RawMessage{event(t, "old-a", 20), raw, event(t, "old-b", 30), raw} {
				go func() {
					<-start
					out, err := c.PersistSelectedRuntimeEvent(ctx, in)
					results <- result{out, err}
				}()
			}
		}
		close(start)
		seen := map[int]int{}
		for range 4 * n {
			r := <-results
			if r.err != nil {
				t.Error(r.err)
				continue
			}
			if len(r.update) == 0 {
				continue
			}
			var row struct{ RepeatCount int }
			if err := json.Unmarshal(r.update, &row); err != nil {
				t.Error(err)
				continue
			}
			seen[row.RepeatCount]++
		}
		if len(seen) != n {
			t.Fatalf("unexpected published totals: %v", seen)
		}
		for i := range n {
			if seen[i+3] != 1 {
				t.Fatalf("published total %d should appear once: %v", i+3, seen)
			}
		}
		// Neither generation of receipt may depend on the writer's process memory.
		reopened := open(t)
		for _, raw := range []json.RawMessage{event(t, "old-a", 20), event(t, "old-b", 30), event(t, "new-0", 0), event(t, "new-11", 44)} {
			if out, err := reopened.PersistSelectedRuntimeEvent(ctx, raw); err != nil || len(out) != 0 {
				t.Fatalf("reopened replay published %s: %v", out, err)
			}
		}
		var same bool
		var repeats int
		var first, last time.Time
		err = pool.QueryRow(ctx, `SELECT seen_receipts=$3::jsonb,(data->>'repeatCount')::int,
    (data->>'firstSeen')::timestamptz,ts FROM binary_exec_events WHERE cluster_id=$1 AND event_hash=$2`,
			cluster, key, legacy).Scan(&same, &repeats, &first, &last)
		if err != nil || !same || repeats != n+2 || !first.Equal(at) || !last.Equal(at.Add(44*time.Second)) {
			t.Fatalf("JSONB unchanged=%v count=%d first=%s last=%s err=%v", same, repeats, first, last, err)
		}
	})

	t.Run("fresh group and rollback", func(t *testing.T) {
		// A failed JSONB write must not leave the delivery marked as accepted.
		clean := event(t, "retry", 300)
		bad := append(append(json.RawMessage(nil), clean[:len(clean)-1]...), `,"detail":"\u0000"}`...)
		if out, err := c.PersistSelectedRuntimeEvent(ctx, bad); err == nil || len(out) != 0 {
			t.Fatalf("invalid value: update=%s err=%v", out, err)
		}
		for i := range 32 {
			raw := clean
			if i > 0 {
				raw = event(t, fmt.Sprint("fresh-", i), 300+i)
			}
			if out, err := c.PersistSelectedRuntimeEvent(ctx, raw); err != nil || len(out) == 0 {
				t.Fatalf("delivery %d: update=%s err=%v", i, out, err)
			}
		}
		reopened := open(t)
		if out, err := reopened.PersistSelectedRuntimeEvent(ctx, clean); err != nil || len(out) != 0 {
			t.Fatalf("replayed corrected event: update=%s err=%v", out, err)
		}
		var empty bool
		var count int
		err := pool.QueryRow(ctx, `SELECT coalesce(seen_receipts,'{}'::jsonb)='{}'::jsonb,(data->>'repeatCount')::int
    FROM binary_exec_events WHERE cluster_id=$1 AND event_hash=$2`,
			cluster, runtimeGroupKey(at.Add(5*time.Minute), "read", "input", "worker", "cid")).Scan(&empty, &count)
		if err != nil || !empty || count != 32 {
			t.Fatalf("fresh group receipt JSONB empty=%v count=%d err=%v", empty, count, err)
		}
	})

	t.Run("federation and clear", func(t *testing.T) {
		// A snapshot can arrive before local delivery. The same source ID
		// may also occur in another window, where it has a separate receipt.
		key := runtimeGroupKey(at.Add(10*time.Minute), "read", "input", "worker", "cid")
		var snapshot map[string]any
		if err := json.Unmarshal(event(t, "retry", 600), &snapshot); err != nil {
			t.Fatal(err)
		}
		snapshot["forensicGroup"], snapshot["repeatCount"] = key, 2
		raw, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.PersistSelectedRuntimeEvent(ctx, raw); err != nil {
			t.Fatal(err)
		}
		for i, id := range []string{"retry", "local-2", "local-3"} {
			out, err := c.PersistSelectedRuntimeEvent(ctx, event(t, id, 600+i))
			var row struct{ RepeatCount int }
			if err != nil || json.Unmarshal(out, &row) != nil || row.RepeatCount != max(2, i+1) {
				t.Fatalf("local delivery %d: update=%s err=%v", i+1, out, err)
			}
		}
		if _, err := c.DeletePodEvents(ctx, "test", "worker", "uid", "cid"); err != nil {
			t.Fatal(err)
		}
		if out, err := c.PersistSelectedRuntimeEvent(ctx, event(t, "retry", 600)); err != nil || len(out) != 0 {
			t.Fatalf("cleared delivery: update=%s err=%v", out, err)
		}
		var left int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM binary_exec_receipts WHERE cluster_id=$1", cluster).Scan(&left); err != nil || left != 0 {
			t.Fatalf("receipts after clear=%d, err=%v", left, err)
		}
	})
}
