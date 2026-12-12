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
	at := time.Now().UTC().Truncate(5 * time.Minute).Add(-5 * time.Minute)
	st.runtimeGroupCutover.Store(&at)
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
	var rows, repeats, receipts int
	if err := pool.QueryRow(ctx, `SELECT count(*),coalesce(max((data->>'repeatCount')::int),0),
 (SELECT count(*) FROM binary_exec_receipts WHERE cluster_id=$1) FROM binary_exec_events WHERE cluster_id=$1`, cluster).Scan(&rows, &repeats, &receipts); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || repeats != n || receipts != n {
		t.Fatalf("history rows=%d, repeats=%d, receipt rows=%d", rows, repeats, receipts)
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

func TestExecutionGroupDimensions(t *testing.T) {
	key := func(path, argv string, uid, result int) string {
		ev := map[string]json.RawMessage{
			"args":   json.RawMessage(`{"argv":` + argv + `}`),
			"uid":    json.RawMessage(fmt.Sprint(uid)),
			"source": json.RawMessage(fmt.Sprintf(`{"returnValue":%d}`, result)),
		}
		return executionGroupKey("base", path, ev)
	}
	first := key("/opt/a/job", `["job","a b"]`, 10, 0)
	for _, got := range []string{
		key("/opt/b/job", `["job","a b"]`, 10, 0),
		key("/opt/a/job", `["job","a","b"]`, 10, 0),
		key("/opt/a/job", `["job","a b"]`, 20, 0),
		key("/opt/a/job", `["job","a b"]`, 10, 1),
	} {
		if got == first {
			t.Fatal("different executions shared a group")
		}
	}
}

func TestConnectionGroupUsesPeer(t *testing.T) {
	key := func(v string) string { return connectionGroupKey("base", json.RawMessage(v)) }
	first := key(`{"addr":{"sin_addr":"127.0.0.1","sin_port":443}}`)
	if first != key(`{"addr":{"sin_addr":"127.0.0.1","sin_port":"443"}}`) {
		t.Fatal("numeric and string forms split")
	}
	if first == key(`{"addr":{"sin_addr":"127.0.0.1","sin_port":8443}}`) {
		t.Fatal("ports conflated")
	}
	if key(`{"addr":{"sin6_addr":"::1","sin6_port":443}}`) == key(`{"addr":{"sin6_addr":"::1","sin6_port":8443}}`) {
		t.Fatal("IPv6 ports conflated")
	}
}

func TestExecutionGroupIdentityAndRepair(t *testing.T) {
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
	cluster := fmt.Sprintf("exec-repair-%d", time.Now().UnixNano())
	if err := st.EnsureCluster(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	// The production cutover can be in the future after migration; exercise
	// the new grouping with data inside the visible history window.
	at := time.Now().UTC().Truncate(5 * time.Minute).Add(-5 * time.Minute)
	st.runtimeGroupCutover.Store(&at)
	c := st.Cluster(cluster)
	write := func(id string, offset time.Duration, enriched bool) json.RawMessage {
		t.Helper()
		ev := map[string]any{"event_id": id, "ts": at.Add(offset), "syscall": "execve", "process": "job", "containerId": "cid", "cmdline": "job", "execpath": "/opt/job", "uid": 1000}
		if enriched {
			ev["namespace"] = "ns"
			ev["pod"] = "p"
			ev["podUID"] = "pod-1"
		}
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.PersistSelectedRuntimeEvent(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	write("first", time.Second, false)
	write("first", time.Second, true)
	write("second", 0, false)
	page, err := c.QueryFilteredBinaryEvents(ctx, ForensicEventQuery{Namespace: "ns", Pod: "p", PodUID: "pod-1"})
	if err != nil || len(page.Events) != 1 {
		t.Fatal("missing repaired event", err)
	}
	var event struct {
		PodUID      string
		Namespace   string
		Pod         string
		Ts          time.Time
		FirstSeen   time.Time
		RepeatCount int
	}
	if err := json.Unmarshal(page.Events[0], &event); err != nil {
		t.Fatal(err)
	}
	if event.PodUID != "pod-1" || event.Pod != "p" || event.Namespace != "ns" || event.RepeatCount != 2 || !event.FirstSeen.Equal(at) || !event.Ts.Equal(at.Add(time.Second)) {
		t.Fatalf("incorrect group: %+v", event)
	}
	// Recreate the legacy layout, including its JSONB receipts, before
	// replaying the execution under the more precise fg5 key.
	old := runtimeGroupKey(at, "execve", "job", "job", "cid")
	if _, err := pool.Exec(ctx, `WITH moved AS (
		DELETE FROM binary_exec_receipts WHERE cluster_id=$1 RETURNING event_hash
	)
	UPDATE binary_exec_events SET event_hash=$2, data=jsonb_set(data,'{forensicGroup}',to_jsonb($2::text)),
		seen_receipts=(SELECT jsonb_object_agg(right(event_hash,64),true) FROM moved)
			|| jsonb_build_object('count',local_receipt_count), local_receipt_count=NULL
	WHERE cluster_id=$1`, cluster, old); err != nil {
		t.Fatal(err)
	}
	if got := write("first", time.Second, true); len(got) != 0 {
		t.Fatal("legacy execution counted a second time")
	}
}
