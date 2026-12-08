package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRuntimeGroupWireKey(t *testing.T) {
	ts, err := time.Parse(time.RFC3339, "2026-12-08T09:41:32+03:00")
	if err != nil {
		t.Fatal(err)
	}
	if got := runtimeGroupKey(ts, "openat", "/var/run/secrets/kubernetes.io/serviceaccount/token", "reports-control", "container-1"); got != "fg4:80ba6965dfb1cdca006d797100976b81206a2b93a9c1fd206c9cfe98a6a6d433" {
		t.Fatalf("group key = %q", got)
	}
}

func TestRuntimeGroupConcurrentReplay(t *testing.T) {
	dsn := os.Getenv("AUDIT_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable migrated PostgreSQL")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	st, err := NewFromPool(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	cluster := fmt.Sprintf("openat-%d", time.Now().UnixNano())
	if err := st.EnsureCluster(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	c := st.Cluster(cluster)
	var at time.Time
	if err := pool.QueryRow(ctx, "SELECT starts_at FROM forensic_runtime_cutover WHERE singleton").Scan(&at); err != nil {
		t.Fatal(err)
	}
	event := func(i int) json.RawMessage {
		raw, err := json.Marshal(map[string]any{"event_id": fmt.Sprint(i), "id": i, "pid": i, "ts": at.Add(time.Duration(i) * time.Millisecond), "namespace": "test", "pod": "controller", "containerId": "cid", "cmdline": "token", "syscall": "openat", "process": "reports-control", "args": map[string]int{"flags": i}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	const n = 32
	results := make(chan error, 2*n)
	for i := 0; i < n; i++ {
		raw := event(i)
		for range 2 {
			go func() { _, err := c.PersistSelectedRuntimeEvent(ctx, raw); results <- err }()
		}
	}
	for range 2 * n {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	var rows, repeats, legacyReceipts int
	if err := pool.QueryRow(ctx, `SELECT count(*),coalesce(max((data->>'repeatCount')::int),0),
 (SELECT count(*) FROM binary_exec_receipts WHERE cluster_id=$1) FROM binary_exec_events WHERE cluster_id=$1`, cluster).Scan(&rows, &repeats, &legacyReceipts); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || repeats != n || legacyReceipts != 0 {
		t.Fatalf("history rows=%d, repeats=%d, additional receipt rows=%d", rows, repeats, legacyReceipts)
	}
	if got, err := c.PersistSelectedRuntimeEvent(ctx, event(0)); err != nil || len(got) != 0 {
		t.Fatalf("replayed SSE update=%s err=%v", got, err)
	}
	update, err := c.PersistSelectedRuntimeEvent(ctx, event(n))
	if err != nil {
		t.Fatal(err)
	}
	var group struct {
		ForensicGroup string
		RepeatCount   int
	}
	if err := json.Unmarshal(update, &group); err != nil || group.RepeatCount != n+1 || group.ForensicGroup != runtimeGroupKey(at, "openat", "token", "reports-control", "cid") {
		t.Fatalf("SSE update=%s err=%v", update, err)
	}
	if got, err := c.PersistSelectedRuntimeEvent(ctx, update); err != nil || len(got) != 0 {
		t.Fatalf("federation replay=%s err=%v", got, err)
	}

	for _, syscall := range []string{"execve", "execveat", "connect", "socket", "read", "write", "mount", "future_syscall"} {
		t.Run(syscall, func(t *testing.T) {
			for i := range 2 {
				var payload map[string]any
				if err := json.Unmarshal(event(i), &payload); err != nil {
					t.Fatal(err)
				}
				payload["syscall"], payload["event_id"] = syscall, fmt.Sprintf("%s-%d", syscall, i)
				raw, err := json.Marshal(payload)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.PersistSelectedRuntimeEvent(ctx, raw); err != nil {
					t.Fatal(err)
				}
			}
			var rows, repeats int
			if err := pool.QueryRow(ctx, `SELECT count(*),coalesce(max((data->>'repeatCount')::int),0)
 FROM binary_exec_events WHERE cluster_id=$1 AND syscall=$2`, cluster, syscall).Scan(&rows, &repeats); err != nil {
				t.Fatal(err)
			}
			if rows != 1 || repeats != 2 {
				t.Fatalf("rows=%d repeats=%d", rows, repeats)
			}
		})
	}
}
