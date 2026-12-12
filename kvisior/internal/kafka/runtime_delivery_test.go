package kafka

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/agentwire"
	"github.com/wolfee-watcher/kvisior/internal/push"
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func TestRuntimeIdleRecovery(t *testing.T) {
	var p runtimeProgress
	p.running.Store(true)
	p.partitions.Store(1)
	now := time.Now()
	old := now.Add(-runtimeStall * 2).UnixNano()
	p.failedFetch.Store(old)
	p.failedCommit.Store(old)
	p.OnBrokerRead(kgo.BrokerMetadata{}, 12, 0, 0, 0, nil)
	p.recoverIdle(now)
	if p.ready(now) {
		t.Fatal("a heartbeat is not a successful Fetch")
	}
	p.OnBrokerRead(kgo.BrokerMetadata{}, 1, 0, 0, 0, nil)
	p.recoverIdle(now)
	if !p.ready(now) {
		t.Fatal("transient error survived a healthy idle poll")
	}
}

func TestRuntimeCommitRetriesAndRejoins(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	c := &Consumer{}
	attempts := 0
	err := c.commitRuntime(ctx, func(attempt context.Context) error {
		if _, ok := attempt.Deadline(); !ok {
			t.Fatal("commit lacks timeout")
		}
		attempts++
		if attempts == 1 {
			return kerr.NotCoordinator
		}
		return nil
	})
	if err != nil || attempts != 2 || c.progress.failedCommit.Load() != 0 || c.delivery.commitErrors.Load() != 1 {
		t.Fatalf("transient retry attempts=%d err=%v", attempts, err)
	}
	attempts = 0
	err = c.commitRuntime(ctx, func(context.Context) error { attempts++; return kerr.IllegalGeneration })
	if !errors.Is(err, kerr.IllegalGeneration) || attempts != 1 {
		t.Fatalf("fenced commit attempts=%d err=%v", attempts, err)
	}
}

func TestRuntimeFiltersPrePolicyReplays(t *testing.T) {
	at := time.Now().UTC()
	m := rules.New()
	m.Replace([]rules.Rule{{ID: "rule", Syscall: "read", ActiveFrom: at}})
	pub := &selectedTestPublisher{}
	c := &Consumer{matcher: m, pub: pub}
	for _, raw := range []string{`{"syscall":"read"}`, `{"syscall":"read","ts":"bad"}`, `{"syscall":"read","timestamp":"2020-01-01T00:00:00Z"}`} {
		if err := c.processRecordAt(t.Context(), []byte(raw), at.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if c.delivery.selected.Load() != 0 || len(pub.events) != 0 {
		t.Fatal("replay predating the rule was selected")
	}
	if err := c.processRecordAt(t.Context(), []byte(`{"syscall":"read"}`), at); err != nil || c.delivery.selected.Load() != 1 {
		t.Fatalf("exact start not selected: %v", err)
	}
}

func TestAgentQuarantinesInvalidScanAndHistory(t *testing.T) {
	h := push.New(nil, nil, nil, nil)
	key := bytes.Repeat([]byte{1}, 32)
	for _, tc := range []struct {
		path, body string
		handler    http.HandlerFunc
		rejected   int
	}{
		{"/internal/push/scan", `{"image":"demo","workloads":[{"pod":"p","observedAt":"not-a-time"}]}`, h.HandleScan, 1},
		{"/internal/push/histories", `{"histories":[null,{"image":""}]}`, h.HandleHistories, 2},
	} {
		body := []byte(tc.body)
		if _, err := agentwire.Payloads(tc.path, body); err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithTimeout(t.Context(), time.Second)
		stats := &agentDelivery{}
		a := agentReceiver{cluster: "demo", key: key, stats: stats, routes: tc.handler, produce: func(_ context.Context, out *kgo.Record, fn func(*kgo.Record, error)) {
			if agentHeader(out, "reason") != "http_400" {
				t.Fatalf("unexpected reason %s", agentHeader(out, "reason"))
			}
			fn(out, nil)
		}, commit: func(context.Context, ...*kgo.Record) error {
			if stats.quarantined.Load() != int64(tc.rejected) {
				t.Fatal("early commit")
			}
			return nil
		}}
		err := a.consume(ctx, agentwire.Record(key, "demo", "agent", tc.path, body))
		stop()
		if err != nil || stats.commits.Load() != 1 || stats.retries.Load() != 0 || stats.delivered.Load() != 0 {
			t.Fatalf("unexpected delivery %s: %v", tc.path, err)
		}
	}
}

func TestRuntimeViolationReplaySSE(t *testing.T) {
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
		"CREATE TEMP TABLE binary_exec_events (LIKE public.binary_exec_events INCLUDING ALL)",
		"CREATE TEMP TABLE kvisior_violations (LIKE public.kvisior_violations INCLUDING ALL)",
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	m := rules.New()
	now := time.Now().UTC().Truncate(time.Microsecond)
	m.Replace([]rules.Rule{{ID: "test", Syscall: "read", ActiveFrom: now.Add(-time.Hour)}})
	pub := &selectedTestPublisher{}
	c := &Consumer{cluster: "replay", store: st, matcher: m, pub: pub}
	raw := []byte(`{"syscall":"read","namespace":"ns","pod":"p","id":"recent"}`)
	for range 2 {
		if err := c.processRecordAt(ctx, raw, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.processRecordAt(ctx, []byte(`{"syscall":"read","namespace":"ns","pod":"p","id":"older"}`), now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range pub.events {
		if e.Type == "violation" {
			count++
		}
	}
	var id string
	if err := pool.QueryRow(ctx, `SELECT data->>'id' FROM kvisior_violations`).Scan(&id); err != nil || id != "recent" || count != 1 {
		t.Fatalf("SSE count=%d stored=%q err=%v", count, id, err)
	}
}
