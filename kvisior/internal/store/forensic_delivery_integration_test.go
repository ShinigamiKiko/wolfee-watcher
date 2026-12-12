package store

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"testing"
	"time"
)

func TestForensicGroupedReplayAndHistory(t *testing.T) {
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
	cl := fmt.Sprintf("forensic-test-%d", time.Now().UnixNano())
	if err := st.EnsureCluster(ctx, cl); err != nil {
		t.Fatal(err)
	}
	c := st.Cluster(cl)
	ts := time.Now().UTC().Truncate(5 * time.Minute)
	write := func(id string, at time.Time, pid int, argv string) {
		raw, err := json.Marshal(map[string]any{"id": pid, "event_id": id, "ts": at, "pod": "p", "namespace": "test", "podUID": "uid", "containerId": "cid", "cmdline": "echo " + argv, "args": map[string]any{"argv": []string{argv}}, "process": "sh", "syscall": "execve", "pid": pid})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = c.PersistSelectedRuntimeEvent(ctx, raw); err != nil {
			t.Fatal(err)
		}
	}
	write("a", ts, 1, "a")
	write("b", ts, 2, "a")
	write("a", ts, 99, "a")
	write("c", ts, 3, "b")
	write("d", ts.Add(-5*time.Minute), 4, "a")
	q := ForensicEventQuery{Namespace: "test", Pod: "p", PodUID: "uid", Limit: 2}
	page, err := c.QueryFilteredBinaryEvents(ctx, q)
	if err != nil || !page.HasOlder || len(page.Events) != 2 {
		t.Fatal(page, err)
	}
	q.BeforeID = page.OlderCursor
	older, err := c.QueryFilteredBinaryEvents(ctx, q)
	if err != nil || older.HasOlder || len(older.Events) != 1 {
		t.Fatal(older, err)
	}
	var total int
	for _, raw := range append(page.Events, older.Events...) {
		var r struct{ RepeatCount int }
		if err = json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		total += r.RepeatCount
	}
	if total != 4 {
		t.Fatalf("unique executions = %d, want 4", total)
	}
	sums, err := c.QueryBinaryEventSummary(ctx)
	if err != nil || len(sums) != 1 || sums[0].Count != 4 {
		t.Fatalf("namespace summary=%v, err=%v", sums, err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO anomaly_events(cluster_id,kind,data) VALUES ($1,'port_scan','{"src_pod":"p","src_namespace":"test","src_pod_uid":"uid"}')`, cl)
	if err != nil {
		t.Fatal(err)
	}
	counts, err := c.QueryForensicAnomalyCounts(ctx)
	if err != nil || len(counts) != 1 || counts[0].Count != 1 {
		t.Fatal(counts, err)
	}
	rows, err := c.QueryPodAnomalies(ctx, "test", "p", "uid", "", 0)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	rows, err = c.QueryPodAnomalies(ctx, "test", "p", "other", "", 0)
	if err != nil || len(rows) != 0 {
		t.Fatal("cross-pod contamination", rows, err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO anomaly_events(cluster_id,kind,data) VALUES ($1,'port_scan','{"src_pod":"p","src_namespace":"test","src_pod_uid":"other"}')`, cl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.PersistSelectedRuntimeEvent(ctx, json.RawMessage(`{"id":"other","namespace":"test","pod":"p","podUID":"other","containerId":"cid-2","syscall":"execve"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DeletePodEvents(ctx, "test", "p", "", ""); err == nil {
		t.Fatal("name-only delete unexpectedly succeeded")
	}
	deleted, err := c.DeletePodEvents(ctx, "test", "p", "uid", "cid")
	if err != nil || deleted.Runtime != 3 || deleted.Anomaly != 1 {
		t.Fatal(deleted, err)
	}
	other, err := c.QueryFilteredBinaryEvents(ctx, ForensicEventQuery{Namespace: "test", Pod: "p", PodUID: "other"})
	if err != nil || len(other.Events) != 1 {
		t.Fatal("other pod generation lost", err)
	}
	rows, err = c.QueryPodAnomalies(ctx, "test", "p", "other", "", 0)
	if err != nil || len(rows) != 1 {
		t.Fatal("other pod anomaly lost", err)
	}
	var receipts int
	err = pool.QueryRow(ctx, "SELECT COUNT(*) FROM binary_exec_receipts WHERE cluster_id=$1", cl).Scan(&receipts)
	if err != nil || receipts != 0 {
		t.Fatal(receipts, err)
	}
}
