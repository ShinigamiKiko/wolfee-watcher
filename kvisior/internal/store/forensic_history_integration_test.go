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

func TestForensicHistoryPaginationIntegration(t *testing.T) {
	dsn := os.Getenv("DELIVERY_TEST_DSN")
	if dsn == "" {
		t.Skip("DELIVERY_TEST_DSN is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := &Store{pool: pool}
	ns := fmt.Sprintf("forensic-history-test-%d", time.Now().UnixNano())
	pod := "deleted-pod"
	ts := time.Now().UTC().Truncate(time.Second)
	defer pool.Exec(ctx, `DELETE FROM runtime_events WHERE data->>'namespace'=$1`, ns)
	for i := 0; i < 5; i++ {
		b, _ := json.Marshal(map[string]any{"id": fmt.Sprintf("%s-%d", ns, i), "ts": ts, "namespace": ns, "pod": pod, "syscall": "execve"})
		if err := s.InsertRuntimeEvent(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	summary, err := s.ForensicSummaries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range summary {
		if row.Namespace == ns && row.Pod == pod && row.Count == 5 {
			found = true
		}
	}
	if !found {
		t.Fatal("historical pod count missing")
	}
	cursor := ""
	seen := map[string]bool{}
	for {
		page, next, err := s.ForensicEvents(ctx, ns, pod, nil, []string{"execve"}, cursor, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range page {
			var event struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &event); err != nil {
				t.Fatal(err)
			}
			if seen[event.ID] {
				t.Fatalf("duplicate %s", event.ID)
			}
			seen[event.ID] = true
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if len(seen) != 5 {
		t.Fatalf("got %d records, want 5", len(seen))
	}
	newUID := "new-pod-uid"
	b, _ := json.Marshal(map[string]any{"id": ns + "-new", "ts": ts, "namespace": ns, "pod": pod, "podUID": newUID, "syscall": "execve"})
	if err := s.InsertRuntimeEvent(ctx, b); err != nil {
		t.Fatal(err)
	}
	page, _, err := s.ForensicEvents(ctx, ns, pod, &newUID, []string{"execve"}, "", 10)
	if err != nil || len(page) != 1 {
		t.Fatalf("new pod UID returned %d events: %v", len(page), err)
	}
	oldUID := ""
	page, _, err = s.ForensicEvents(ctx, ns, pod, &oldUID, []string{"execve"}, "", 10)
	if err != nil || len(page) != 5 {
		t.Fatalf("legacy pod returned %d events: %v", len(page), err)
	}
	// A previously selected event stays in history after the watch is removed.
	b, _ = json.Marshal(map[string]any{"id": ns + "-watched", "ts": ts, "namespace": ns, "pod": pod, "podUID": newUID, "syscall": "security_inode_unlink"})
	if err := s.InsertRuntimeEvent(ctx, b); err != nil { t.Fatal(err) }
	page, _, err = s.ForensicEvents(ctx, ns, pod, &newUID, nil, "", 10)
	if err != nil || len(page) != 2 { t.Fatalf("selected history returned %d events: %v", len(page), err) }
	if _, _, err := s.ForensicEvents(ctx, ns, pod, nil, []string{"execve"}, "invalid!", 2); err == nil {
		t.Fatal("invalid cursor accepted")
	}
}
