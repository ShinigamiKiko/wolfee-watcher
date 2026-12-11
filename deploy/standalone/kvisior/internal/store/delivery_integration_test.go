package store

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/kvisior/internal/hub"
)

// Run only against the disposable database initialized by central-migrate.
func TestDeliveryPersistenceIntegration(t *testing.T) {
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
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	raw := json.RawMessage(`{"id":"integration-` + stamp + `","ts":"` + stamp + `","syscall":"connect"}`)
	for _, node := range []string{"node-a", "node-b"} {
		data, _ := json.Marshal(map[string]string{"node":node})
		fp := FingerprintOnNode("host-rule-"+stamp, "", "", node, time.Now())
		if err := s.WriteViolationChecked(ctx, "syscall", "host-rule-"+stamp, "test", "high", "", "", fp, data); err != nil {
			t.Fatal(err)
		}
	}
	var hosts int
	if err := pool.QueryRow(ctx, `SELECT count(DISTINCT node) FROM kvisior_violations WHERE rule_id=$1`, "host-rule-"+stamp).Scan(&hosts); err != nil || hosts != 2 {
		t.Fatalf("expected two host violations, got %d: %v", hosts, err)
	}
	for i := 0; i < 2; i++ {
		if err := s.InsertRuntimeEvent(ctx, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AppendEvent(ctx, hub.Event{Type: "tracee_event", Data: raw}); err != nil {
		t.Fatal(err)
	}
	if err := s.PersistRuntimeBatch(ctx, []json.RawMessage{raw, raw}); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ui_event_stream WHERE data->>'id'=$1`, "integration-"+stamp).Scan(&count); err != nil || count != 1 {
		t.Fatalf("replayed single and batch journal rows=%d: %v", count, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM runtime_events WHERE data->>'id'=$1`, "integration-"+stamp).Scan(&count); err != nil || count != 1 {
		t.Fatalf("runtime retry count=%d: %v", count, err)
	}
	ruleID := "delivery-rule-"+stamp
	if _, err := pool.Exec(ctx, `INSERT INTO runtime_policies(id,data) VALUES($1,'{"enabled":true}')`,ruleID); err != nil { t.Fatal(err) }
	defer pool.Exec(ctx,`DELETE FROM runtime_policies WHERE id=$1`,ruleID)
	alert := IncomingAlert{RuleID:ruleID,DeliveryID: "integration-" + stamp, Source: "test", DetType: "test", Data: raw}
	for i := 0; i < 2; i++ {
		if err := s.InsertAlerts(ctx, []IncomingAlert{alert}); err != nil {
			t.Fatal(err)
		}
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE delivery_id=$1`, alert.DeliveryID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("alert retry count=%d: %v", count, err)
	}
	var start int64
	if err := pool.QueryRow(ctx, `SELECT coalesce(max(id),0) FROM ui_event_journal`).Scan(&start); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			data, _ := json.Marshal(map[string]any{"test": stamp, "n": i})
			errs <- s.AppendEvent(ctx, hub.Event{Type: "delivery_test", Data: data})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	page, err := s.EventsAfter(ctx, start, 7)
	if err != nil || len(page) != 7 {
		t.Fatalf("first page=%d: %v", len(page), err)
	}
	remaining, err := s.EventsAfter(ctx, page[6].ID, 100)
	if err != nil || len(remaining) != 13 {
		t.Fatalf("resume page=%d: %v", len(remaining), err)
	}
	if err := s.AppendEvent(ctx, page[0].Event); err != nil {
		t.Fatal(err)
	}
	all, err := s.EventsAfter(ctx, start, 100)
	if err != nil || len(all) != 20 {
		t.Fatalf("journal duplicated delivery=%d: %v", len(all), err)
	}
}
