package kafka

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

func TestWatchReplaySkipsOtherPodsBeforeInflation(t *testing.T) {
	r := watchReplay{before: time.Now(), gaps: map[string]time.Time{}, watches: map[string]podwatch.WatchSnapshot{"ns/watch": {}}}
	for _, key := range []string{"ns/other", "ns/watch", ""} {
		if err := r.visit(&kgo.Record{Key: []byte(key), Value: []byte("malformed")}); err != nil {
			t.Fatal(err)
		}
	}
	if r.scanned != 3 || r.decoded != 2 || len(r.gaps) != 2 || !r.gaps["ns/other"].IsZero() {
		t.Fatal("incorrect gap scope")
	}
}

// Opt in only with disposable services. The target record precedes more than
// 5,000 unrelated records and 32 MiB of expanded event data on its partition.
func TestWatchReplayAcrossWindows(t *testing.T) {
	broker, dsn := os.Getenv("FORENSIC_TEST_BROKER"), os.Getenv("AUDIT_TEST_DSN")
	if broker == "" || dsn == "" {
		t.Skip("requires disposable Kafka and PostgreSQL")
	}
	t.Setenv("KVISIOR_WATCH_REPLAY_RECORDS", "0")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	st, err := store.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	topic := fmt.Sprintf("watch-%d", time.Now().UnixNano())
	if err = st.EnsureCluster(ctx, topic); err != nil {
		t.Fatal(err)
	}
	scope := st.Cluster(topic)
	at := time.Now().UTC()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	_, err = db.Exec(ctx, `INSERT INTO pod_syscall_watches(cluster_id,pod_key,namespace,pod,syscalls,updated_at) VALUES($1,'ns/watch','ns','watch','["mmap"]',$2)`, topic, at.Add(-40*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	watch := podwatch.New(scope, watchring.New(ctx))
	if err = watch.Load(ctx); err != nil {
		t.Fatal(err)
	}
	cl, err := kgo.NewClient(kgo.SeedBrokers(broker), kgo.RecordPartitioner(kgo.ManualPartitioner()))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if _, err = kadm.NewClient(cl).CreateTopic(ctx, 3, 1, nil, topic); err != nil {
		t.Fatal(err)
	}
	makeRow := func(key, sc string, ago time.Duration, data string) *kgo.Record {
		ts := at.Add(-ago)
		b, e := json.Marshal(map[string]any{"pod": strings.TrimPrefix(key, "ns/"), "namespace": "ns", "pod_uid": "uid", "syscall": sc, "ts": ts, "detail": data})
		if e != nil {
			t.Fatal(e)
		}
		return &kgo.Record{Topic: topic, Key: []byte(key), Timestamp: ts, Value: b}
	}
	old := makeRow("ns/watch", "mmap", 34*time.Minute, "old")
	noise := makeRow("ns/noise", "read", 24*time.Minute, strings.Repeat("x", 3600))
	packed := runtimewire.Pack([]*kgo.Record{noise, noise})
	if packed == nil || runtimewire.ExpandedSize(packed.Value)*5100 <= 32<<20 {
		t.Fatal("insufficient test data")
	}
	batch := []*kgo.Record{old}
	for i := 0; i < 5100; i++ {
		r := *packed
		batch = append(batch, &r)
	}
	recent := makeRow("ns/watch", "mmap", time.Minute, "recent")
	legacy := makeRow("ns/watch", "mmap", time.Minute, "legacy")
	legacy.Partition = 1
	legacy.Key = nil
	batch = append(batch, recent, legacy)
	if err = cl.ProduceSync(ctx, batch...).FirstErr(); err != nil {
		t.Fatal(err)
	}
	WarmWatchRing(ctx, []string{broker}, topic, watch)
	h := watch.History("ns", "watch", "uid", "")
	if len(h.Events) != 3 || h.Partial || h.Replaying {
		t.Fatalf("history size=%d partial=%v busy=%v", len(h.Events), h.Partial, h.Replaying)
	}
	t.Setenv("KVISIOR_WATCH_REPLAY_RECORDS", "3")
	limited := podwatch.New(scope, watchring.New(ctx))
	if err = limited.Load(ctx); err != nil {
		t.Fatal(err)
	}
	WarmWatchRing(ctx, []string{broker}, topic, limited)
	h = limited.History("ns", "watch", "uid", "")
	if len(h.Events) != 2 || !h.Partial || len(h.Missing) != 1 || h.Missing[0] != "mmap" {
		t.Fatalf("expected recent records and a scoped warning: %+v", h)
	}
}
