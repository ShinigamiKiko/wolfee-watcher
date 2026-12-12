package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/kafka"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestForensicKafkaDeliveryAPI(t *testing.T) {
	broker, topic, dsn := os.Getenv("FORENSIC_TEST_BROKER"), os.Getenv("FORENSIC_TEST_TOPIC"), os.Getenv("AUDIT_TEST_DSN")
	if broker == "" || topic == "" || dsn == "" {
		t.Skip("requires source fixture in disposable Kafka and migrated PostgreSQL")
	}
	ctx, stop := context.WithTimeout(context.Background(), 6*time.Minute)
	defer stop()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	st, err := store.NewFromPool(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	scope := st.Cluster(clusterctx.Local())
	// A watch only populates volatile history. A matching policy is required
	// to persist connect, whereas execve is kept independently.
	watch := podwatch.New(scope, watchring.New(ctx))
	ruleID := "control-" + topic
	if _, err := pool.Exec(ctx, `INSERT INTO runtime_policies (id,data,active_from)
		VALUES ($1,jsonb_build_object('id',$1::text,'name','control connect','syscall','connect',
		'namespace',$2::text,'enabled',true,'detType','Syscall','sev','low'),now()-interval '1 hour')`, ruleID, topic); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := pool.Exec(cleanup, `DELETE FROM runtime_policies WHERE id=$1`, ruleID); err != nil {
			t.Error(err)
		}
	}()
	if err := watch.SetWatch(ctx, topic, "probe", store.PodWatchSelection{Syscalls: []string{"connect"}}); err != nil {
		t.Fatal(err)
	}
	c, err := kafka.New([]string{broker}, topic, hub.New(8), rules.New(), st, watch)
	if err != nil {
		t.Fatal(err)
	}
	consumerCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); c.Run(consumerCtx) }()
	defer func() { cancel(); <-done }()
	cl, err := kgo.NewClient(kgo.SeedBrokers(broker))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	admin := kadm.NewClient(cl)
	for {
		offsets, err := admin.FetchOffsets(ctx, "kvisior-tracee")
		var count int64
		for _, o := range offsets[topic] {
			if o.At >= 0 {
				count += o.At
			}
		}
		if err == nil && count == 10100 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("committed %d; %v", count, err)
		case <-time.After(150 * time.Millisecond):
		}
	}
	mux := http.NewServeMux()
	registerForensicHistoryRoutes(mux, st, func(h http.Handler) http.Handler { return h }, nil)
	query := func(path string, dest any) {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if err := json.Unmarshal(w.Body.Bytes(), dest); err != nil {
			t.Fatal(err)
		}
	}
	var summary forensicSummary
	query("/v1/forensic-summary", &summary)
	var total int
	for _, s := range summary.Events {
		if s.Namespace == topic {
			total += s.Count
		}
	}
	if total != 5000 {
		t.Fatalf("namespace shows %d events", total)
	}
	// This fixture falls into one five-minute window. The legacy layout
	// predating cutover has one row per connection and one execution group.
	var grouped bool
	if err := pool.QueryRow(ctx, `SELECT min(ts) >= (SELECT starts_at FROM forensic_runtime_cutover WHERE singleton) FROM binary_exec_events WHERE cluster_id=$1 AND ns=$2 AND pod_uid='verify-uid'`, scope.ID(), topic).Scan(&grouped); err != nil {
		t.Fatal(err)
	}
	wantRows := 2501
	if grouped {
		wantRows = 2
	}
	var cursor int64
	ids := map[string]bool{}
	var execs, connections int
	for {
		var page struct {
			Events []struct {
				Syscall     string
				EventID     string `json:"event_id"`
				RepeatCount int
			}
			HasOlder bool  `json:"has_older"`
			Cursor   int64 `json:"older_cursor"`
		}
		path := fmt.Sprintf("/v1/forensic-events?ns=%s&pod=probe&pod_uid=verify-uid&before_id=%d", topic, cursor)
		query(path, &page)
		for _, ev := range page.Events {
			if ev.EventID == "" || ids[ev.EventID] {
				t.Fatal("missing or duplicate event identity")
			}
			ids[ev.EventID] = true
			switch ev.Syscall {
			case "execve":
				execs += ev.RepeatCount
			case "connect":
				connections += max(1, ev.RepeatCount)
			default:
				t.Fatalf("unselected syscall %s", ev.Syscall)
			}
		}
		if !page.HasOlder {
			break
		}
		if cursor != 0 && page.Cursor >= cursor {
			t.Fatal("non-advancing cursor")
		}
		cursor = page.Cursor
	}
	if len(ids) != wantRows || execs+connections != total || execs != 2500 || connections != 2500 {
		t.Fatalf("summary=%d detail=%d executions=%d selected=%d", total, len(ids), execs, connections)
	}
	t.Logf("Kafka offsets=10100; UI rows=%d; executions=%d; selected connect=%d; unselected read=0", len(ids), execs, connections)
}
