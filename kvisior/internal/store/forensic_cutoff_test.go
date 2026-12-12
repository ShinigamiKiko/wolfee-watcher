package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/kvisior/internal/events"
)

// Clear must outlive the absence of a Watch and the deletion of all receipt
// rows. Use both current and legacy grouping within the same source window.
func TestForensicClearReplayAndHistoryWindow(t *testing.T) {
	dsn := os.Getenv("AUDIT_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable migrated PostgreSQL")
	}
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	st := &Store{pool: pool}
	cluster := fmt.Sprintf("forensic-cutoff-%d", time.Now().UnixNano())
	if err := st.EnsureCluster(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	c := st.Cluster(cluster)
	var now time.Time
	if err := pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	cutover := now.Add(-time.Hour)
	st.runtimeGroupCutover.Store(&cutover)
	write := func(id, uid, cid, ip string, at time.Time, want bool) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"event_id": id, "ts": at, "namespace": "n", "pod": "p", "podUID": uid, "podIP": ip, "containerId": cid, "syscall": "execve", "process": "worker", "cmdline": "worker"})
		got, err := c.PersistSelectedRuntimeEvent(ctx, raw)
		if err != nil || (len(got) > 0) != want {
			t.Fatalf("write %s changed=%v want=%v err=%v", id, len(got) > 0, want, err)
		}
	}
	before := now.Add(-time.Second)
	write("uid", "one", "c1", "", before, true)
	write("missing", "", "c2", "", before, true)
	write("legacy", "one", "c1", "", now.Add(-2*time.Hour), true)
	write("other", "two", "c3", "ip", before, true)
	write("plain", "one", "", "", before, true)
	deleted, err := c.DeletePodEvents(ctx, "n", "p", "one", "c1", "c2", "c2", "")
	if err != nil || deleted.Runtime != 4 || deleted.ClearedAt.IsZero() {
		t.Fatalf("delete: %+v %v", deleted, err)
	}
	write("uid", "one", "c1", "", before, false)
	write("missing", "", "c2", "", before, false)
	write("legacy", "one", "c1", "", now.Add(-2*time.Hour), false)
	write("plain", "one", "", "", before, false)
	write("at-boundary", "one", "c1", "", deleted.ClearedAt, false)
	write("expired", "one", "c1", "", now.Add(-25*time.Hour), false)
	write("fresh", "one", "c1", "", deleted.ClearedAt.Add(time.Microsecond), true)
	write("fresh2", "", "c2", "", deleted.ClearedAt.Add(time.Microsecond), true)
	write("ip-only", "", "", "ip", before, true)
	write("other-id", "", "c4", "ip", before, true)
	for _, age := range []string{"-25 hours", "1 hour"} {
		if _, err := pool.Exec(ctx, `INSERT INTO binary_exec_events(cluster_id,event_hash,ts,ns,pod,pod_uid,data)
 VALUES ($1,$2,now()+($2::text)::interval,'n','p','one','{"syscall":"execve"}')`, cluster, age); err != nil {
			t.Fatal(err)
		}
	}
	q := ForensicEventQuery{Namespace: "n", Pod: "p", PodUID: "one", ContainerIDs: []string{"c1", "c2"}, PodIP: "ip"}
	page, err := c.QueryFilteredBinaryEvents(ctx, q)
	if err != nil || len(page.Events) != 3 {
		t.Fatalf("scoped history = %d, want 3, err=%v", len(page.Events), err)
	}
	for _, raw := range page.Events {
		var row struct {
			ID     string `json:"event_id"`
			Repeat int    `json:"repeatCount"`
		}
		if err := json.Unmarshal(raw, &row); err != nil || (row.ID != "fresh" && row.ID != "fresh2" && row.ID != "ip-only") || row.Repeat > 1 {
			t.Fatalf("unexpected replay %s", raw)
		}
	}
	summary, err := c.QueryBinaryEventSummary(ctx)
	if err != nil || len(summary) != 5 {
		t.Fatalf("summary %+v: %v", summary, err)
	}

	t.Run("inflight write observes committed cutoff", func(t *testing.T) {
		if pool.Config().MaxConns < 2 {
			t.Skip("requires two isolated connections")
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", forensicClearLock(cluster, "n", "p")); err != nil {
			t.Fatal(err)
		}
		if err := c.recordWatchClear(ctx, tx, "n", "p", "racing", nil, now); err != nil {
			t.Fatal(err)
		}
		raw := json.RawMessage(`{"namespace":"n","pod":"p","podUID":"racing","syscall":"execve","event_id":"delayed"}`)
		result := make(chan error, 1)
		go func() {
			out, err := c.PersistSelectedRuntimeEventAt(ctx, raw, before)
			if err == nil && len(out) > 0 {
				err = fmt.Errorf("published delayed record after Clear")
			}
			result <- err
		}()
		// Wait for the concurrent statement at the shared lock. Sleeping for a
		// fixed interval would not prove it started before this commit.
		for {
			var waiting bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks waiter JOIN pg_locks holder
			 USING (locktype,database,classid,objid,objsubid)
			 WHERE waiter.locktype='advisory' AND holder.pid=pg_backend_pid() AND holder.granted AND NOT waiter.granted)`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			select {
			case err := <-result:
				t.Fatalf("writer did not wait for Clear: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(5 * time.Millisecond):
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	})
}

func TestWatchSettingUpgradePreservesOnlyContinuousKeys(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Microsecond)
	old, err := decodePodWatch(`["open","read"]`, start)
	if err != nil {
		t.Fatal(err)
	}
	old.ClearedAt = map[string]time.Time{"uid:one": start}
	changed := nextPodWatch(old, PodWatchSelection{Syscalls: []string{"open"}, LSMHooks: []string{"read"}}, start.Add(time.Second))
	raw, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodePodWatch(string(raw), changed.UpdatedAt)
	if err != nil {
		t.Fatal(err)
	}
	next := nextPodWatch(restored, PodWatchSelection{Syscalls: []string{"open", "read"}, LSMHooks: []string{"read"}}, start.Add(2*time.Second))
	want := map[string]time.Time{WatchKey(events.Syscall, "open"): start, WatchKey(events.LSMHook, "read"): changed.UpdatedAt, WatchKey(events.Syscall, "read"): next.UpdatedAt}
	for key, at := range want {
		if !next.SinceByKey[key].Equal(at) {
			t.Fatalf("start for %s=%v want %v", key, next.SinceByKey[key], at)
		}
	}
	if !next.ClearedAt["uid:one"].Equal(start) {
		t.Fatal("lost clear cutoff")
	}
}
