package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Run against a disposable database, never the production database.
func TestForensicLogDeliveryIDsIntegration(t *testing.T) {
	dsn := os.Getenv("FORENSIC_LOG_TEST_DSN")
	if dsn == "" { t.Skip("FORENSIC_LOG_TEST_DSN is not set") }
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil { t.Fatal(err) }
	defer pool.Close()
	_, err = pool.Exec(ctx, `CREATE TABLE container_logs (
		id bigserial PRIMARY KEY, ts timestamptz NOT NULL, ns text NOT NULL,
		pod text NOT NULL, container text NOT NULL, log text NOT NULL, delivery_id text UNIQUE, metadata jsonb)`)
	if err != nil { t.Fatal(err) }
	s := &Store{pool:pool}
	ts := time.Now().UTC().Truncate(time.Second)
	batch := []ContainerLogEntry{{Ts:ts, Log:"a", DeliveryID:"a"}, {Ts:ts, Log:"b", DeliveryID:"b"}}
	if err := s.InsertContainerLogEntries(ctx, "node", "ns", "pod", "app", batch); err != nil { t.Fatal(err) }
	if err := s.InsertContainerLogEntries(ctx, "node", "ns", "pod", "app", batch); err != nil { t.Fatal(err) }
	if err := s.InsertContainerLogEntries(ctx, "node", "ns", "pod", "app", []ContainerLogEntry{{Ts:ts, Log:"c", DeliveryID:"c"}}); err != nil { t.Fatal(err) }
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM container_logs`).Scan(&count); err != nil || count != 3 {
		t.Fatalf("expected three independent entries after retry, got %d: %v", count, err)
	}
}
