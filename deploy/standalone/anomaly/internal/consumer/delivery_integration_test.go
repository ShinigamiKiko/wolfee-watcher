package consumer

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/anomaly-detector/internal/broadcast"
)

func TestAnomalyAndOutboxAtomicPersistence(t *testing.T) {
	dsn := os.Getenv("DELIVERY_TEST_DSN")
	if dsn == "" {
		t.Skip("DELIVERY_TEST_DSN is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	c := &Consumer{pool: pool, bcast: broadcast.New()}
	prefix := "integration-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	for _, kind := range []AnomalyKind{KindUnauthorizedFlow, KindPortScan} {
		a := &AnomalyEvent{Ts: time.Now(), Kind: kind, SrcNamespace: "test", SrcPod: "app"}
		id := prefix + ":" + string(kind)
		if err := c.emit(ctx, a, id); err != nil {
			t.Fatal(err)
		}
		if err := c.emit(ctx, a, id); err != nil {
			t.Fatal(err)
		}
	}
	var saved, pending int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM anomaly_events WHERE ext_id LIKE $1`, prefix+"%").Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM anomaly_delivery_outbox WHERE event_id LIKE $1`, prefix+"%").Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if saved != 2 || pending != 2 {
		t.Fatalf("saved=%d pending=%d, want two distinct detections and two pending deliveries", saved, pending)
	}
}

func TestSourceIdentitySurvivesDuplicateKafkaDelivery(t *testing.T) {
	a := &kgo.Record{Topic: "tracee-events", Partition: 0, Offset: 1, Value: []byte(`{"id":"source-1"}`)}
	b := &kgo.Record{Topic: a.Topic, Partition: 2, Offset: 99, Value: a.Value}
	if sourceIdentity(a) != sourceIdentity(b) {
		t.Fatal("retry at another Kafka offset changed event identity")
	}
}
