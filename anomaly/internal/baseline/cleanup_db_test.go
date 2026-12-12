package baseline

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// One session keeps both sweeps isolated in a temporary table. There is no
// clusters table, no metadata client, and no active detector for retired.
func TestGlobalAndStandaloneCleanup(t *testing.T) {
	dsn := os.Getenv("ANOMALY_TEST_DSN")
	if dsn == "" {
		t.Skip("set ANOMALY_TEST_DSN for isolated PostgreSQL test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	// Fail closed if pgx ever replaces the connection that owns the temp table.
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_temp"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err = pool.Exec(ctx, `CREATE TEMP TABLE anomaly_events(
 id BIGSERIAL PRIMARY KEY,cluster_id text NOT NULL,kind text NOT NULL,
 ts timestamptz NOT NULL,silenced_at timestamptz)`); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"live", "retired"} {
		if _, err = pool.Exec(ctx, `INSERT INTO anomaly_events(cluster_id,kind,ts,silenced_at) VALUES
   ($1,'normal',$2,NULL),($1,'normal',now(),NULL),
   ($1,'normal',now(),$3),($1,'normal',$2,now()),
   ($1,'honeypot_probe',$4,NULL),($1,'honeypot_probe',now(),$3)`,
			id, time.Now().Add(-AnomalyEventTTL-time.Hour), time.Now().Add(-AnomalySilentTTL-time.Hour), time.Now().Add(-HoneypotProbeTTL-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = pool.Exec(ctx, `INSERT INTO anomaly_events(cluster_id,kind,ts) SELECT 'retired','normal',now()-interval '16 days' FROM generate_series(1,$1::int)`, anomalyCleanupBatch); err != nil {
		t.Fatal(err)
	}
	assertCount := func(id string, expected int) {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM anomaly_events WHERE cluster_id=$1`, id).Scan(&count); err != nil || count != expected {
			t.Fatalf("cluster %s count=%d want %d err=%v", id, count, expected, err)
		}
	}
	live := "live"
	sweepAnomalyEvents(ctx, pool, &live)
	assertCount("live", 3)
	assertCount("retired", 6+anomalyCleanupBatch)
	sweepAnomalyEvents(ctx, pool, nil)
	assertCount("live", 3)
	assertCount("retired", 3)
}
