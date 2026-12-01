package store

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestForensicMetadataRoundTripIntegration(t *testing.T) {
	dsn := os.Getenv("FORENSIC_META_TEST_DSN"); if dsn == "" { t.Skip("FORENSIC_META_TEST_DSN not set") }
	ctx := context.Background(); pool, err := pgxpool.New(ctx, dsn); if err != nil { t.Fatal(err) }; defer pool.Close()
	_, err = pool.Exec(ctx, `CREATE TABLE forensic_events (ts timestamptz default now(), ns text, pod text, path text, op text, size bigint, mtime text, sha256 text, snapped_at text, metadata jsonb, UNIQUE(ns,pod,path,op,snapped_at))`)
	if err != nil { t.Fatal(err) }
	s := &Store{pool:pool}; entry := ForensicEntry{Path:"/file",Op:"modified",SnappedAt:"2026-11-29T00:00:00Z",Metadata:json.RawMessage(`{"mode":493,"uid":1000}`)}
	if err := s.InsertForensicEvents(ctx,"ns","pod",[]ForensicEntry{entry}); err != nil { t.Fatal(err) }
	rows, err := s.QueryForensicEvents(ctx,"ns","pod"); if err != nil { t.Fatal(err) }
	if len(rows) != 1 { t.Fatalf("unexpected rows: %+v",rows) }
	var m map[string]int; if err := json.Unmarshal(rows[0].Metadata,&m); err != nil || m["mode"] != 493 || m["uid"] != 1000 { t.Fatalf("metadata: %s %v",rows[0].Metadata,err) }
}
