package hub

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

func TestAlertPartitionRetryWithKafka(t *testing.T) {
	broker := os.Getenv("FORENSIC_TEST_BROKER")
	prefix := os.Getenv("FORENSIC_TEST_TOPIC")
	if broker == "" || prefix == "" {
		t.Skip("requires disposable Kafka topic")
	}
	topic := fmt.Sprintf("%s-alert-%d", prefix, time.Now().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	producer, err := kgo.NewClient(kgo.SeedBrokers(broker), kgo.RecordPartitioner(kgo.ManualPartitioner()))
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	admin := kadm.NewClient(producer)
	if _, err = admin.CreateTopic(ctx, 2, 1, nil, topic); err != nil {
		t.Fatal(err)
	}
	send := func(p int32, value string) {
		t.Helper()
		if err := producer.ProduceSync(ctx, &kgo.Record{Topic: topic, Partition: p, Value: []byte(value)}).FirstErr(); err != nil {
			t.Fatal(err)
		}
	}
	send(0, "prefix")
	send(0, "unavailable")
	send(0, "after")
	send(1, "healthy")
	cl, err := kgo.NewClient(kgo.SeedBrokers(broker), kgo.ConsumerGroup(topic), kgo.ConsumeTopics(topic), kgo.DisableAutoCommit(), kgo.BlockRebalanceOnPoll(), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	workerCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	defer func() { stop(); <-done; cl.Close() }()
	var recovered atomic.Bool
	var attempts atomic.Int32
	go func() {
		defer close(done)
		consumeAlerts(workerCtx, cl, nil, func(_ context.Context, r *kgo.Record) error {
			if string(r.Value) == "unavailable" {
				attempts.Add(1)
				if !recovered.Load() {
					return errors.New("quarantine unavailable")
				}
			}
			return nil
		})
	}()
	waitOffsets := func(want0, want1 int64) {
		t.Helper()
		var last0, last1 int64
		for ctx.Err() == nil {
			offsets, err := admin.FetchOffsets(ctx, topic)
			if err == nil {
				p0, ok0 := offsets.Lookup(topic, 0)
				p1, ok1 := offsets.Lookup(topic, 1)
				last0, last1 = p0.At, p1.At
				if ok0 && ok1 && p0.Err == nil && p1.Err == nil && last0 == want0 && last1 == want1 {
					return
				}
				if ok0 && last0 > want0 {
					t.Fatalf("offset passed a failed record: %d > %d", last0, want0)
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("offsets got (%d,%d), want (%d,%d)", last0, last1, want0, want1)
	}
	waitOffsets(1, 1)
	send(1, "healthy-again")
	waitOffsets(1, 2)
	recovered.Store(true)
	waitOffsets(3, 2)
	if attempts.Load() < 2 {
		t.Fatal("failed record was not retried")
	}
}
