package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func forensicIndexTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dsn := os.Getenv("DELIVERY_TEST_DSN")
	if dsn == "" {
		t.Skip("DELIVERY_TEST_DSN is not set")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return &Store{pool: pool}, fmt.Sprintf("history-index-test-%d", time.Now().UnixNano())
}

func TestRuntimeEventSearchableColumns(t *testing.T) {
	s, ns := forensicIndexTestStore(t)
	defer s.pool.Exec(context.Background(), `DELETE FROM runtime_events WHERE data->>'namespace'=$1`, ns)
	raw, _ := json.Marshal(map[string]any{"id": ns, "ts": time.Now(), "namespace": ns, "pod": "api", "podUID": "uid-api", "syscall": "execve"})
	if err := s.InsertRuntimeEvent(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	var gotNS, gotPod, gotUID, gotSyscall string
	if err := s.pool.QueryRow(context.Background(), `SELECT namespace,pod,pod_uid,syscall FROM runtime_events WHERE namespace=$1 LIMIT 1`, ns).Scan(&gotNS, &gotPod, &gotUID, &gotSyscall); err != nil {
		t.Fatal(err)
	}
}

func TestForensicEventsFilteredHonorsFromAndCursor(t *testing.T) {
	s, ns := forensicIndexTestStore(t)
	ctx := context.Background()
	defer s.pool.Exec(ctx, `DELETE FROM runtime_events WHERE data->>'namespace'=$1`, ns)
	pod := "api"
	current := time.Now().UTC().Truncate(time.Second)
	old := current.Add(-48 * time.Hour)
	for i, ts := range []time.Time{current, current, current, old} {
		raw, _ := json.Marshal(map[string]any{
			"id": fmt.Sprintf("%s-%d", ns, i), "ts": ts, "namespace": ns, "pod": pod,
			"podUID": "uid-api", "containerId": "container-api", "syscall": "execve",
			"cmdline": fmt.Sprintf("ls --sequence=%d", i), "process": "ls", "args": map[string]any{"sequence": i},
		})
		if err := s.InsertRuntimeEvent(ctx, raw); err != nil {
			t.Fatal(err)
		}
	}

	filter := ForensicEventFilter{
		Namespace: ns, Pod: pod, From: current.Add(-24 * time.Hour), Limit: 2,
	}
	seen := map[string]bool{}
	for {
		page, next, err := s.ForensicEventsFiltered(ctx, filter)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range page {
			var event struct {
				ID string    `json:"id"`
				TS time.Time `json:"ts"`
			}
			if err := json.Unmarshal(raw, &event); err != nil {
				t.Fatal(err)
			}
			if event.TS.Before(filter.From) {
				t.Fatalf("event %s predates requested cutoff", event.ID)
			}
			if seen[event.ID] {
				t.Fatalf("duplicate event %s", event.ID)
			}
			seen[event.ID] = true
		}
		if next == "" {
			break
		}
		filter.Cursor = next
	}
	if len(seen) != 3 {
		t.Fatalf("received %d current events, want 3", len(seen))
	}
}

func TestForensicEventsFilteredUsesKeysetIndex(t *testing.T) {
	s, ns := forensicIndexTestStore(t)
	ctx := context.Background()
	defer s.pool.Exec(ctx, `DELETE FROM runtime_events WHERE namespace LIKE $1`, ns+"%")
	_, err := s.pool.Exec(ctx, `INSERT INTO runtime_events(event_id,ts,data)
		SELECT $1||'-'||g, now()-(g%120)*interval '1 second', jsonb_build_object(
			'id',$1||'-'||g, 'ts',now()-(g%120)*interval '1 second',
			'namespace',CASE WHEN g%20=0 THEN $1 ELSE $1||'-other-'||(g%20) END,
			'pod',CASE WHEN g%10=3 THEN 'other' ELSE 'api' END,
			'podUID',CASE WHEN g%10=3 THEN 'other-uid' ELSE 'uid-api' END,
			'cmdline',$1||'-cmd-'||g,'process','explain','containerId',$1||'-container-'||g,
			'syscall',CASE WHEN g%2=0 THEN 'execve' ELSE 'openat' END)
		FROM generate_series(1,20000) g`, ns)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `ANALYZE runtime_events`); err != nil {
		t.Fatal(err)
	}
	uid := "uid-api"
	query, args := forensicEventsQuery(ForensicEventFilter{
		Namespace: ns, Pod: "api", PodUID: &uid, Syscalls: []string{"execve"},
		From: time.Now().Add(-24 * time.Hour), Limit: 100,
	}, forensicCursor{Time: time.Now().Add(24 * time.Hour), ID: "\uffff"})
	rows, err := s.pool.Query(ctx, `EXPLAIN `+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "idx_runtime_events_forensic_keyset") {
		t.Fatalf("keyset index was not selected:\n%s", plan.String())
	}
}
