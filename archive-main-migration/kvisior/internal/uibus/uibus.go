package uibus

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/wolfee-watcher/kvisior/internal/hub"
)

const Topic = "kvisior-ui-events"

type Bus struct {
	hub      *hub.Hub
	producer *kgo.Client
	brokers  []string
}

func New(ctx context.Context, h *hub.Hub, brokers []string) *Bus {
	b := &Bus{hub: h, brokers: brokers}
	if len(brokers) == 0 {
		return b
	}
	producer, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.DefaultProduceTopic(Topic),
		kgo.RecordDeliveryTimeout(5*time.Second),
	)
	if err != nil {
		slog.Warn("kafka_producer_failed", "component", "kvisior/uibus", "error", err)
		return b
	}
	b.producer = producer

	go func() {
		cCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		adm := kadm.NewClient(producer)
		if _, err := adm.CreateTopic(cCtx, 1, -1, nil, Topic); err != nil &&
			!strings.Contains(err.Error(), "TOPIC_ALREADY_EXISTS") {
			slog.Error("kafka_topic_failed", "component", "kvisior/uibus", "error", err)
		}
	}()
	go b.runConsumer(ctx)
	slog.Info("kafka_fanout_enabled", "component", "kvisior/uibus")
	return b
}

func (b *Bus) Publish(e hub.Event) {
	if b.producer == nil {
		b.hub.Publish(e)
		return
	}
	data, err := json.Marshal(e)
	if err != nil {
		b.hub.Publish(e)
		return
	}
	b.producer.Produce(context.Background(), &kgo.Record{Value: data}, func(_ *kgo.Record, err error) {
		if err != nil {
			slog.Warn("kafka_produce_failed", "component", "kvisior/uibus", "error", err)
			b.hub.Publish(e)
		}
	})
}

func (b *Bus) runConsumer(ctx context.Context) {
	cl, err := kgo.NewClient(
		kgo.SeedBrokers(b.brokers...),
		kgo.ConsumeTopics(Topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd()),
		kgo.FetchMaxBytes(8<<20),
		kgo.FetchMaxPartitionBytes(1<<20),
		kgo.BrokerMaxReadBytes(16<<20),
	)
	if err != nil {
		slog.Warn("kafka_consumer_failed", "component", "kvisior/uibus", "error", err)
		return
	}
	defer cl.Close()
	for {
		if ctx.Err() != nil {
			return
		}
		fetches := cl.PollFetches(ctx)
		for _, fe := range fetches.Errors() {
			if ctx.Err() == nil {
				slog.Error("kafka_consume_failed", "component", "kvisior/uibus", "partition", fe.Partition, "error", fe.Err)
			}
		}
		fetches.EachRecord(func(r *kgo.Record) {
			var e hub.Event
			if json.Unmarshal(r.Value, &e) == nil && e.Type != "" {
				b.hub.Publish(e)
			}
		})
	}
}
