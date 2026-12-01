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

func TestAuditHistoryPaginationIntegration(t *testing.T) {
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
	marker := fmt.Sprintf("audit-history-test-%d", time.Now().UnixNano())
	ts := time.Now().UTC().Truncate(time.Second)
	defer pool.Exec(ctx, `DELETE FROM audit_events WHERE "user"=$1`, marker)
	for i := 0; i < 205; i++ {
		data, _ := json.Marshal(map[string]any{"id": fmt.Sprintf("%s-%d", marker, i), "timestamp": ts, "user": marker, "kind": "get", "resource": "pods", "namespace": "test", "userAgent": "audit-history-client"})
		if err := s.InsertAuditEvent(ctx, data); err != nil {
			t.Fatal(err)
		}
	}
	from, to := ts.Add(-time.Second), ts.Add(time.Second)
	filter := AuditHistoryFilter{Limit: 37, From: &from, To: &to, Action: "GET", User: marker, Resource: "pod", Namespace: "tes", Client: "history-client"}
	seen := map[string]bool{}
	var firstCursor int64
	for {
		events, next, err := s.AuditHistory(ctx, filter)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range events {
			var e struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &e); err != nil {
				t.Fatal(err)
			}
			if seen[e.ID] {
				t.Fatalf("duplicate event %s", e.ID)
			}
			seen[e.ID] = true
		}
		if firstCursor == 0 && next > 0 {
			firstCursor = next
			data, _ := json.Marshal(map[string]any{"id": marker + "-new", "timestamp": ts, "user": marker, "kind": "get", "resource": "pods", "namespace": "test", "userAgent": "audit-history-client"})
			if err := s.InsertAuditEvent(ctx, data); err != nil {
				t.Fatal(err)
			}
		}
		if next == 0 {
			break
		}
		filter.BeforeID = next
	}
	if len(seen) != 205 {
		t.Fatalf("got %d events, want 205 without newly inserted event", len(seen))
	}
	filter.BeforeID = 0
	filter.Action = "list"
	events, _, err := s.AuditHistory(ctx, filter)
	if err != nil || len(events) != 0 {
		t.Fatalf("action filter returned %d events: %v", len(events), err)
	}
	filter.Action = "get"
	filter.Client = "not-present"
	events, _, err = s.AuditHistory(ctx, filter)
	if err != nil || len(events) != 0 {
		t.Fatalf("client filter returned %d events: %v", len(events), err)
	}
}
