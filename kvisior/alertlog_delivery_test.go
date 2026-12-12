package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func TestAlertLogMixedEnvelopes(t *testing.T) {
	id := strings.Repeat("a", 64)
	valid := `{"source":"sensor","timestamp":"2026-12-01T10:00:00.123456789Z","deliveryId":"` + id + `"}`
	cases := []struct {
		body string
		ok   bool
	}{
		{valid, true}, {`{"alerts":[` + valid + `,{"source":"sensor"},{"source":"other"}]}`, true},
		{strings.Replace(valid, id, strings.ToUpper(id), 1), false},
		{strings.Replace(valid, id, id[:63], 1), false},
		{`{"alerts":[` + valid + `,{"source":"sensor","deliveryId":"` + id + `"}]}`, false},
		{`{"alerts":[` + valid + `,null]}`, false},
		{`{"alerts":[{"source":"sensor","timestamp":"broken"}]}`, false},
		{`{"alerts":null}`, false}, {`{"alerts":[]}`, true}, {`{"source":"sensor"}`, true},
	}
	for _, tc := range cases {
		if _, ok := decodeAlertLog([]byte(tc.body)); ok != tc.ok {
			t.Fatalf("accepted=%v wanted %v: %s", ok, tc.ok, tc.body)
		}
	}
	w := httptest.NewRecorder()
	handleAlertLog(nil, w, httptest.NewRequest(http.MethodPost, "/internal/alert-log", strings.NewReader(valid+strings.Repeat(" ", 4<<20))))
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("truncated valid prefix ACK: %d", w.Code)
	}
}

// Keep all fixture tables on a single disposable connection. Exercise the
// HTTP path and the unique index from the migrated schema together.
func TestSensorAlertDeliveryID(t *testing.T) {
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
	st, err := store.NewFromPool(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"CREATE TEMP TABLE alerts (LIKE public.alerts INCLUDING ALL)",
		"CREATE TEMP TABLE clusters (LIKE public.clusters INCLUDING ALL)",
		"CREATE TEMP TABLE runtime_policies AS SELECT 'fixture'::text id,true enabled,now()-interval '1 hour' active_from,now() updated_at",
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	push := func(cluster string, alerts ...alertLogReq) int {
		t.Helper()
		body, err := json.Marshal(map[string]any{"alerts": alerts})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(clusterctx.WithAuthenticatedAgent(ctx, cluster), "POST", "/internal/alert-log", strings.NewReader(string(body)))
		w := httptest.NewRecorder()
		handleAlertLog(st, w, req)
		return w.Code
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	a := alertLogReq{Timestamp: now, Source: "sensor", RuleID: "fixture", RuleName: "example", Severity: "HIGH", DetType: "Deploy", Fingerprint: "same", DeliveryID: strings.Repeat("a", 64), Persist: true}
	b := a
	b.DeliveryID = strings.Repeat("b", 64)
	stale := a
	stale.DeliveryID = strings.Repeat("c", 64)
	stale.Timestamp = now.Add(-3 * time.Hour)
	bad := b
	bad.Detail = "invalid\x00text"
	if code := push("agent-a", a, bad); code != 400 {
		t.Fatalf("bad value %d", code)
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM alerts").Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial batch %d: %v", count, err)
	}
	for range 2 {
		if code := push("agent-a", a, a, b, stale); code != 204 {
			t.Fatalf("batch %d", code)
		}
	}
	if code := push("agent-b", a); code != 204 {
		t.Fatalf("other cluster %d", code)
	}
	legacy := a
	legacy.DeliveryID = ""
	legacy.Timestamp = time.Time{}
	other := a
	other.Source = "tracee-bridge"
	if code := push("agent-a", legacy, legacy, other); code != 204 {
		t.Fatalf("legacy %d", code)
	}
	var unique, old, correctTime int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*),COUNT(source_delivery_id),COUNT(*) FILTER (WHERE source_delivery_id IS NULL),
 COUNT(*) FILTER (WHERE source_delivery_id IS NOT NULL AND ts=$1) FROM alerts`, now).Scan(&count, &unique, &old, &correctTime); err != nil || count != 6 || unique != 3 || old != 3 || correctTime != 3 {
		t.Fatalf("rows=%d keyed=%d legacy=%d time=%d err=%v", count, unique, old, correctTime, err)
	}
}
