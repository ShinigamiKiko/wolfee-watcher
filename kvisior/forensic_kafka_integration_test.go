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
	ctx, stop := context.WithTimeout(context.Background(), 90*time.Second)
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
	watch := podwatch.New(scope, nil)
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
	var groups int
	for _, s := range summary.Events {
		if s.Namespace == topic {
			groups += s.Count
		}
	}
	if groups != 2501 {
		t.Fatalf("namespace shows %d rows", groups)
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
				connections++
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
	if len(ids) != groups || execs != 2500 || connections != 2500 {
		t.Fatalf("summary=%d detail=%d executions=%d watched=%d", groups, len(ids), execs, connections)
	}
	t.Logf("Kafka offsets=10100; UI rows=%d; executions=%d; selected connect=%d; unselected read=0", groups, execs, connections)
}
