package consumer

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/anomaly-detector/internal/broadcast"
)

// Keep temporary tables on a single session for isolation from other consumers.
func testDB(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("ANOMALY_TEST_DSN")
	if dsn == "" {
		t.Skip("set ANOMALY_TEST_DSN to a disposable database migrated by central")
	}
	t.Setenv("CLUSTER_ID", "default")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return ctx, pool
}

func TestReadAttemptPolicyAndReplay(t *testing.T) {
	for _, op := range []string{"openat", "vfs_read", "vfs_readv"} {
		t.Run(op, func(t *testing.T) { checkReadPolicy(t, op) })
	}
}

func checkReadPolicy(t *testing.T, op string) {
	ctx, pool := testDB(t)
	c := testConsumer()
	defer c.recon.Stop()
	c.pool = pool
	c.bcast = broadcast.New()
	for _, stmt := range []string{
		`CREATE TEMP TABLE anomaly_events (LIKE public.anomaly_events INCLUDING ALL)`,
		`CREATE TEMP TABLE alerts (LIKE public.alerts INCLUDING ALL)`,
		`CREATE TEMP TABLE anomaly_group_receipts (LIKE public.anomaly_group_receipts INCLUDING ALL)`,
		`CREATE TEMP TABLE runtime_policies AS SELECT 'fixture'::text id, false enabled, 'Syscall'::text det_type,
		 '{"id":"fixture","syscall":"openat","pathFilter":"/etc/shadow"}'::jsonb data,
		 now()-interval '2 hours' active_from, now() updated_at`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE runtime_policies SET data=jsonb_set(data,'{syscall}',to_jsonb($1::text))`, op); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Truncate(time.Hour)
	send := func(id, path string, ret int) {
		t.Helper()
		r := &kgo.Record{Topic: "opens", Timestamp: stamp, Value: event(map[string]any{
			"namespace": "demo", "pod": "worker", "syscall": op, "event_id": id,
			"args": map[string]any{"pathname": path, "flags": 0, "returnValue": ret},
		})}
		if err := c.persistRecord(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	send("off", "/etc/shadow", 3)
	if _, err := pool.Exec(ctx, "UPDATE runtime_policies SET enabled=true"); err != nil {
		t.Fatal(err)
	}
	send("other", "/proc/self/status", 3)
	send("first", "/etc/shadow", 3)
	send("first", "/etc/shadow", 3)
	send("next", "/etc/shadow", 4)
	send("denied", "/etc/shadow", -13)
	var groups, occurrences, alerts int
	if err := pool.QueryRow(ctx, `SELECT count(*),sum((data->>'occurrences')::int),
	 (SELECT count(*) FROM alerts) FROM anomaly_events`).Scan(&groups, &occurrences, &alerts); err != nil {
		t.Fatal(err)
	}
	if op != "openat" {
		var n int64
		if err := pool.QueryRow(ctx, `SELECT (data->>'read_bytes')::bigint FROM anomaly_events WHERE kind='sensitive_file_read' AND data->>'read_result'='read'`).Scan(&n); err != nil || n != 7 {
			t.Fatalf("expected 7 bytes after replay, got %d: %v", n, err)
		}
	}
	if groups != 2 || occurrences != 3 || alerts != 2 || c.delivery.liveOnly.Load() != 2 {
		t.Fatalf("groups %d, occurrences %d, alerts %d, live-only %d", groups, occurrences, alerts, c.delivery.liveOnly.Load())
	}
}

func TestAnomalyDeliveryReplay(t *testing.T) {
	ctx, pool := testDB(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TEMP TABLE anomaly_events (LIKE public.anomaly_events INCLUDING ALL)")
	exec("CREATE TEMP TABLE alerts (LIKE public.alerts INCLUDING ALL)")
	exec("CREATE TEMP SEQUENCE alert_attempt")
	exec(`CREATE TEMP TABLE runtime_policies AS SELECT 'fixture'::text id, TRUE enabled, 'Syscall'::text det_type,
 '{"id":"fixture","syscall":"execve"}'::jsonb data, now()-interval '1 hour' active_from, now() updated_at`)
	exec(`CREATE FUNCTION pg_temp.fail_first_alert() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN IF nextval('pg_temp.alert_attempt')=1 THEN RAISE EXCEPTION 'transient alert failure'; END IF; RETURN NEW; END $$`)
	exec("CREATE TRIGGER fail_first BEFORE INSERT ON alerts FOR EACH ROW EXECUTE FUNCTION pg_temp.fail_first_alert()")
	c := testConsumer()
	defer c.recon.Stop()
	c.pool = pool
	c.bcast = broadcast.New()
	c.recordMemfd(&AnomalyEvent{SrcNamespace: "src", SrcPod: "sample", SrcPID: "7", Ts: time.Now()})
	// A Kafka timestamp establishes that this live event occurred after
	// policy activation even when the sensor omits its timestamp.
	r := &kgo.Record{Topic: "events", Partition: 0, Offset: 10, Timestamp: time.Now(), Value: event(map[string]any{"namespace": "src", "pod": "sample", "pid": "7", "syscall": "execve"})}
	if err := c.persistRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	if got := c.emitFailures.Load(); got != 1 {
		t.Fatalf("expected one retry, got %d", got)
	}
	assertCounts := func(want int) {
		t.Helper()
		var events, alerts, linked int
		err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM anomaly_events),(SELECT count(*) FROM alerts),
		 (SELECT count(*) FROM anomaly_events e JOIN alerts a ON a.cluster_id=e.cluster_id AND a.data->>'id'=e.id::text AND a.rule_name=e.kind)`).Scan(&events, &alerts, &linked)
		if err != nil || events != want || alerts != want || linked != want {
			t.Fatalf("events=%d alerts=%d linked=%d want=%d err=%v", events, alerts, linked, want, err)
		}
	}
	assertCounts(1)
	a := &AnomalyEvent{Ts: time.Now().UTC(), Kind: KindFilelessExec, SrcPod: "sample"}
	if _, err := c.emit(ctx, a, r); err != nil {
		t.Fatal(err)
	}
	assertCounts(1)

	// A pre-upgrade record once had two results. Replay them in reversed order.
	r.Offset++
	old := &AnomalyEvent{Ts: time.Now().UTC(), Kind: KindPolicyBlocked, SrcPod: "sample"}
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO anomaly_events(ts,kind,data,ext_id) VALUES($1,$2,$3,'0:11:0')`, old.Ts, string(old.Kind), raw)
	other := &AnomalyEvent{Ts: old.Ts, Kind: KindSuspiciousPort}
	for _, e := range []*AnomalyEvent{other, old, old, other} {
		if _, err := c.emit(ctx, e, r); err != nil {
			t.Fatal(err)
		}
	}
	assertCounts(3)

	// When an existing positional row already has an alert, adoption preserves it.
	exec(`UPDATE anomaly_events SET ext_id='0:11:1' WHERE ext_id='events:0:11:suspicious_port'`)
	if _, err := c.emit(ctx, other, r); err != nil {
		t.Fatal(err)
	}
	assertCounts(3)
}

func TestTrapRefreshKeepsLastCompleteSnapshot(t *testing.T) {
	ctx, pool := testDB(t)
	// An invalid row occurs after a valid one. Neither may replace the old snapshot.
	_, err := pool.Exec(ctx, `CREATE TEMP TABLE honeypots AS SELECT 'default'::text cluster_id, 'first'::text id,
 'ns'::text namespace, 'name'::text name, 'svc'::text service, 'kind'::text kind, 1 port, 1 target_port,
 '10.0.0.1'::text cluster_ip, '{}'::jsonb selector`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO honeypots SELECT cluster_id,NULL,namespace,name,service,kind,port,target_port,cluster_ip,selector FROM honeypots"); err != nil {
		t.Fatal(err)
	}
	index := newTrapIndex(pool)
	index.list = []trap{{ID: "old"}}
	if got := index.load(ctx); len(got) != 1 || got[0].ID != "old" {
		t.Fatalf("partial refresh: %v", got)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE honeypots"); err != nil {
		t.Fatal(err)
	}
	index.at = time.Time{}
	if got := index.load(ctx); len(got) != 0 {
		t.Fatalf("empty registry: %v", got)
	}
}
