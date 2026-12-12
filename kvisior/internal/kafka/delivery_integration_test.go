package kafka

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

// Requires an isolated Kafka instance and a disposable migrated PostgreSQL.
// The bad call is valid JSON but PostgreSQL cannot store NUL in jsonb.
func TestPackedDeliveryAndWatchRestart(t *testing.T) {
	broker, dsn := os.Getenv("FORENSIC_TEST_BROKER"), os.Getenv("AUDIT_TEST_DSN")
	if broker == "" || dsn == "" {
		t.Skip("requires disposable Kafka and PostgreSQL")
	}
	t.Setenv("KAFKA_DLQ_TOPIC", "")
	ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
	defer stop()
	st, err := store.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	topic := fmt.Sprintf("delivery-test-%d", time.Now().UnixNano())
	if err := st.EnsureCluster(ctx, topic); err != nil {
		t.Fatal(err)
	}
	scope := st.Cluster(topic)
	watch := podwatch.New(scope, watchring.New(ctx))
	if err := watch.SetWatch(ctx, "ns", "worker", store.PodWatchSelection{Syscalls: []string{"connect"}}); err != nil {
		t.Fatal(err)
	}
	cl, err := kgo.NewClient(kgo.SeedBrokers(broker))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	admin := kadm.NewClient(cl)
	for _, name := range []string{topic, topic + "-quarantine"} {
		if _, err := admin.CreateTopic(ctx, 1, 1, nil, name); err != nil {
			t.Fatal(err)
		}
	}
	rec := func(id, sc, uid, extra string) *kgo.Record {
		raw, err := json.Marshal(map[string]any{"namespace": "ns", "pod": "worker", "podUID": uid, "containerId": "c-" + uid, "ts": time.Now().UTC(), "syscall": sc, "id": id, "detail": extra})
		if err != nil {
			t.Fatal(err)
		}
		return &kgo.Record{Topic: topic, Value: raw}
	}
	bad := rec("bad", "execve", "a", "\x00")
	frame := runtimewire.Pack([]*kgo.Record{bad, rec("ok", "execve", "a", ""), rec("connect1", "connect", "a", ""), rec("connect2", "connect", "b", "")})
	if frame == nil {
		t.Fatal("expected packed record")
	}
	if err := cl.ProduceSync(ctx, frame).FirstErr(); err != nil {
		t.Fatal(err)
	}
	consumer, err := newConsumer(topic, []string{broker}, topic, topic, hub.New(8), rules.New(), st, watch)
	if err != nil {
		t.Fatal(err)
	}
	consumer.captureEdgeWatch = true
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); consumer.Run(cctx) }()
	defer func() { cancel(); <-done }()
	for {
		offsets, err := admin.FetchOffsets(ctx, topic)
		if err == nil && offsets[topic][0].At == 1 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no commit, last error %v", err)
		case <-time.After(150 * time.Millisecond):
		}
	}
	if consumer.dlqDelivered.Load() != 1 || consumer.delivery.saved.Load() != 1 || consumer.delivery.processed.Load() != 3 {
		t.Fatalf("quarantined %d, saved %d, processed %d", consumer.dlqDelivered.Load(), consumer.delivery.saved.Load(), consumer.delivery.processed.Load())
	}
	cl.AddConsumePartitions(map[string]map[int32]kgo.Offset{topic + "-quarantine": {0: kgo.NewOffset().AtStart()}})
	f := cl.PollRecords(ctx, 1)
	if len(f.Records()) != 1 || !bytes.Equal(f.Records()[0].Value, bad.Value) {
		t.Fatalf("missing quarantined call: %v", f.Errors())
	}
	rows, err := scope.QuerySelectedRuntimeEvents(ctx, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected one persisted execution, got %d: %v", len(rows), err)
	}
	cancel()
	<-done
	// Simulate process restarts with a completely fresh in-memory ring.
	recoverWatch := func() *podwatch.Manager {
		next := podwatch.New(scope, watchring.New(ctx))
		if err := next.Load(ctx); err != nil {
			t.Fatal(err)
		}
		WarmWatchRing(ctx, []string{broker}, topic, next)
		return next
	}
	check := func(m *podwatch.Manager, uid string, want int) {
		rows, busy, partial := m.WatchHistory("ns", "worker", uid, "c-"+uid)
		if len(rows) != want || busy || partial {
			t.Fatalf("uid %s: got %d rows, want %d, busy=%v partial=%v", uid, len(rows), want, busy, partial)
		}
	}
	check(watch, "a", 1)
	restored := recoverWatch()
	check(restored, "a", 1)
	check(restored, "b", 1)
	if _, err := scope.DeletePodEvents(ctx, "ns", "worker", "a", "c-a"); err != nil {
		t.Fatal(err)
	}
	restored = recoverWatch()
	check(restored, "a", 0)
	check(restored, "b", 1)
}
