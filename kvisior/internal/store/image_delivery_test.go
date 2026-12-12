package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestImageValidationBeforePersistence(t *testing.T) {
	for _, body := range []string{
		`{"image":"demo","workloads":[{"pod":"p","observedAt":"not-a-time"}]}`,
		`{"image":"demo","workloads":[null]}`, `{"image":"demo","workloads":{}}`, `{"image":"  "}`,
	} {
		if _, err := DecodeImageScan([]byte(body)); err == nil {
			t.Fatalf("invalid scan accepted: %s", body)
		}
	}
	for _, body := range []string{`{"image":"demo"}`, `{"image":"demo","workloads":[{"pod":"p"}]}`} {
		if _, err := DecodeImageScan([]byte(body)); err != nil {
			t.Fatalf("legacy scan: %v", err)
		}
	}
	for _, body := range []string{`{}`, `{"histories":null}`, `{"histories":[null]}`, `{"histories":[{"image":"demo"},{"image":" "}]}`, `{"histories":[]}{}`} {
		if _, err := DecodeImageHistories([]byte(body)); err == nil {
			t.Fatalf("invalid histories accepted: %s", body)
		}
	}
	if _, err := DecodeImageHistories([]byte(`{"histories":[]}`)); err != nil {
		t.Fatal(err)
	}
}

// Run against a disposable migrated database. All writes use temp tables
// on a single connection, including the deliberate late workload failure.
func TestImageDeliveryAtomic(t *testing.T) {
	dsn := os.Getenv("AUDIT_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable migrated PostgreSQL")
	}
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	cfg.MinConns = 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	st, err := NewFromPool(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"CREATE TEMP TABLE image_scans (LIKE public.image_scans INCLUDING ALL)",
		"CREATE TEMP TABLE image_scan_workloads (LIKE public.image_scan_workloads INCLUDING ALL)",
		"CREATE TEMP TABLE image_histories (LIKE public.image_histories INCLUDING ALL)",
		"ALTER TABLE image_scan_workloads ADD CHECK (pod <> 'reject')",
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	scope := st.Cluster("review")
	save := func(body string) error {
		t.Helper()
		scan, err := DecodeImageScan([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return scope.SaveImageScan(ctx, scan)
	}
	a := `{"image":"demo","scannedAt":"2026-01-01T10:00:00Z","version":1,"workloads":[{"pod":"original","podUID":"one"}]}`
	for range 2 {
		if err := save(a); err != nil {
			t.Fatal(err)
		}
	}
	b := `{"image":"demo","scannedAt":"2026-01-01T11:00:00Z","version":2,"workloads":[{"pod":"new","podUID":"two"},{"pod":"reject","podUID":"three"}]}`
	if err := save(b); err == nil {
		t.Fatal("expected second workload to fail")
	}
	var version, count int
	if err := pool.QueryRow(ctx, `SELECT (data->>'version')::int,(SELECT count(*) FROM image_scan_workloads) FROM image_scans WHERE image='demo'`).Scan(&version, &count); err != nil || version != 1 || count != 1 {
		t.Fatalf("partial scan version=%d workloads=%d err=%v", version, count, err)
	}
	// A watcher can report a digest change before it has any local results.
	// An older notification and a replay of the original report must both
	// leave the latest observation and the last real report intact.
	changed := `{"image":"demo","digest":"v3","digestChanged":true,"digestChangedAt":"2026-01-01T12:00:00Z","scannedAt":"2026-01-01T12:00:00Z","status":"done","durationMs":0}`
	earlier := `{"image":"demo","digest":"v2","digestChanged":true,"digestChangedAt":"2026-01-01T11:00:00Z","scannedAt":"2026-01-01T11:00:00Z","status":"done","durationMs":0}`
	for _, body := range []string{changed, earlier, changed, a} {
		if err := save(body); err != nil {
			t.Fatal(err)
		}
	}
	var ok bool
	if err := pool.QueryRow(ctx, `SELECT data->>'version'='1' AND data->>'digest'='v3' AND scanned_at='2026-01-01 10:00:00Z' FROM image_scans WHERE image='demo'`).Scan(&ok); err != nil || !ok {
		t.Fatalf("digest notification replaced scan or replay lost change: %v", err)
	}
	if err := save(`{"image":"demo","scannedAt":"2026-01-01T13:00:00Z","version":4,"status":"done"}`); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT data->>'version'='4' AND NOT data ? 'digestChanged' FROM image_scans WHERE image='demo'`).Scan(&ok); err != nil || !ok {
		t.Fatalf("fresh scan did not replace report: %v", err)
	}
	bad, err := DecodeImageHistories([]byte(`{"histories":[{"image":"first"},{"image":"bad","layer":"\u0000"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = scope.SaveImageHistories(ctx, bad); !IsDataError(err) {
		t.Fatalf("expected PostgreSQL data exception: %v", err)
	}
	if err = pool.QueryRow(ctx, "SELECT COUNT(*) FROM image_histories").Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial history count=%d err=%v", count, err)
	}
	if err = scope.SaveImageHistories(ctx, bad[:1]); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(ctx, "SELECT COUNT(*) FROM image_histories").Scan(&count); err != nil || count != 1 {
		t.Fatalf("valid history count=%d err=%v", count, err)
	}
}
