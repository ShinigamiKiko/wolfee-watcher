package kafka

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

type selectedTestPublisher struct{ events []hub.Event }

func (p *selectedTestPublisher) Publish(e hub.Event) { p.events = append(p.events, e) }

func TestSelectedEventsPersistedAndPublished(t *testing.T) {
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
	if _, err := pool.Exec(ctx, `DELETE FROM binary_exec_events WHERE data->>'id' IN ('without-policy','binary','with-policy')`); err != nil {
		t.Fatal(err)
	}
	st, err := store.NewFromPool(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureCluster(ctx, clusterctx.Local()); err != nil {
		t.Fatal(err)
	}
	matcher := rules.New()
	pub := &selectedTestPublisher{}
	c := &Consumer{store: st, matcher: matcher, pub: pub}
	makeEvent := func(id, sc string) []byte {
		raw, _ := json.Marshal(map[string]any{"id": id, "syscall": sc, "ts": time.Now().UTC(), "namespace": "test", "pod": "p"})
		return raw
	}
	if err := c.processRecord(ctx, makeEvent("without-policy", "connect")); err != nil {
		t.Fatal(err)
	}
	if err := c.processRecord(ctx, makeEvent("binary", "execve")); err != nil {
		t.Fatal(err)
	}
	matcher.Replace([]rules.Rule{{ID: "rule", Syscall: "connect", Namespace: "test"}})
	if err := c.processRecord(ctx, makeEvent("with-policy", "connect")); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM binary_exec_events WHERE data->>'id' IN ('without-policy','binary','with-policy')`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("expected binary and matching policy only, got %d stored events", count)
	}
	history, err := st.Cluster(clusterctx.Local()).QuerySelectedRuntimeEvents(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	matched := 0
	for _, raw := range history {
		var item struct{ ID string }
		_ = json.Unmarshal(raw, &item)
		if item.ID == "binary" || item.ID == "with-policy" {
			matched++
		}
	}
	if matched != 2 {
		t.Fatalf("expected 2 events in UI history, got %d", len(history))
	}
	tracee := 0
	for _, ev := range pub.events {
		if ev.Type == "tracee_event" {
			tracee++
		}
	}
	if tracee != 2 {
		t.Fatalf("expected 2 published runtime events, got %d", tracee)
	}
}
