package hub

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/pkg/env"
	"github.com/wolfee-watcher/tracee-bridge/internal/alerter"
)

const (
	streamMaxMem           = int64(50_000)
	historyReplayCap       = int64(10_000)
	defaultHistoryBackfill = 5_000

	defaultKafkaDeliveryTimeout = 2 * time.Minute
	defaultKafkaMaxBuffered     = 20_000
)

type Hub struct {
	packRepeats     bool
	groups          repeatGroups
	packedSavings   atomic.Int64
	mu              sync.RWMutex
	memHistory      [][]byte
	historyStart    int
	ctx             context.Context
	producer        *kgo.Client
	historyConsumer *kgo.Client
	kafkaTopic      string
	pool            *pgxpool.Pool

	cntReceived   atomic.Int64
	cntPassed     atomic.Int64
	cntDropped    atomic.Int64
	cntFiltered   atomic.Int64
	cntDedup      atomic.Int64
	cntBackfilled atomic.Int64
	cntDedupFlush atomic.Int64
	debugLogs     bool
	startedAt     time.Time

	alertWG sync.WaitGroup
	alerter *alerter.Alerter
}

func (h *Hub) Close(timeout time.Duration) {
	if h == nil {
		return
	}
	if h.producer != nil {
		flushCtx, cancel := context.WithTimeout(context.Background(), timeout)
		if err := h.producer.Flush(flushCtx); err != nil {
			slog.Error("kafka_flush_incomplete",
				"component", "tracee-bridge/hub",
				"timeout", timeout.String(),
				"error", err,
				"impact", "unacknowledged_batches_remain_at_source")
		} else {
			slog.Info("kafka_producer_flushed",
				"component", "tracee-bridge/hub",
				"produced_total", h.cntPassed.Load())
		}
		cancel()
		h.producer.Close()
	}
	if h.historyConsumer != nil {
		h.historyConsumer.Close()
	}
	h.alertWG.Wait()
	if h.pool != nil {
		h.pool.Close()
	}
}

func kafkaDeliveryTimeout() time.Duration {
	return time.Duration(env.Int("HUB_KAFKA_DELIVERY_TIMEOUT_SEC", int(defaultKafkaDeliveryTimeout.Seconds()))) * time.Second
}

func newProducer(brokers []string, topic string, deliveryTimeout time.Duration, maxBuffered int) (*kgo.Client, error) {
	return kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.DefaultProduceTopic(topic),
		kgo.ProducerBatchMaxBytes(10_000_000),
		kgo.ProducerBatchCompression(kgo.ZstdCompression(), kgo.Lz4Compression()),
		kgo.ProducerLinger(5*time.Millisecond),
		kgo.RecordDeliveryTimeout(deliveryTimeout),
		kgo.MaxBufferedRecords(maxBuffered),
		kgo.RequiredAcks(kgo.AllISRAcks()),
	)
}

func New(ctx context.Context, brokers []string, topic string, pgDSN string) *Hub {
	if ctx == nil {
		ctx = context.Background()
	}
	h := &Hub{
		packRepeats: env.Bool("TRACEE_KAFKA_PACK_REPEATS", false),
		debugLogs:   env.Bool("TRACEE_BRIDGE_DEBUG_LOGS", false),
		ctx:         ctx,
		kafkaTopic:  topic,
		startedAt:   time.Now(),
	}
	deliveryTimeout := kafkaDeliveryTimeout()
	maxBuffered := env.Int("HUB_KAFKA_MAX_BUFFERED_RECORDS", defaultKafkaMaxBuffered)
	producer, err := newProducer(brokers, topic, deliveryTimeout, maxBuffered)
	if err != nil {
		slog.Error("kafka_producer_failed", "component", "tracee-bridge/hub", "error", err)
		os.Exit(1)
	}
	h.producer = producer
	slog.Info("kafka_producer_connected",
		"component", "tracee-bridge/hub",
		"brokers", brokers,
		"topic", topic,
		"repeat_packing", h.packRepeats,
		"required_acks", "all_isr",
		"delivery_timeout", deliveryTimeout.String(),
		"max_buffered_records", maxBuffered)

	partitions := int32(env.Int("KAFKA_TOPIC_PARTITIONS", 6))
	replicas := int16(env.Int("KAFKA_TOPIC_REPLICATION", -1))
	adm := kadm.NewClient(producer)
	go ensureTopic(ctx, adm, topic, partitions, replicas)
	if pgDSN != "" {
		go ensureTopic(ctx, adm, topic+"-quarantine", partitions, replicas)
	}

	backfill := env.NonNegInt("SSE_HISTORY_BACKFILL", defaultHistoryBackfill)
	startOffset := kgo.NewOffset().AtEnd()
	if backfill > 0 {
		startOffset = startOffset.Relative(int64(-backfill))
	}
	historyConsumer, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(startOffset),
	)
	if err != nil {
		slog.Error("kafka_history_consumer_failed", "component", "tracee-bridge/hub", "error", err)
		os.Exit(1)
	}
	h.historyConsumer = historyConsumer
	slog.Info("history_source_configured",
		"component", "tracee-bridge/hub",
		"backfill_per_partition", backfill,
		"history_cap", streamMaxMem)
	defer func() { go h.historyLoop() }()
	go h.logFunnelLoop()

	if pgDSN == "" {
		slog.Warn("postgres_dsn_missing",
			"component", "tracee-bridge/hub",
			"mode", "in_memory_history")
		h.alerter = alerter.New(ctx, nil)
		return h
	}
	pool, err := pgxpool.New(ctx, pgDSN)
	if err != nil {
		slog.Warn("postgres_pool_init_failed",
			"component", "tracee-bridge/hub",
			"error", err,
			"history_available", false)
		h.alerter = alerter.New(ctx, nil)
		return h
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		slog.Warn("postgres_unreachable",
			"component", "tracee-bridge/hub",
			"error", err,
			"history_available", false)
		// Keep the pool so initial rules and alert consumption recover after PostgreSQL returns.
	}
	h.pool = pool
	h.alerter = alerter.New(ctx, pool)
	alertClient, err := kgo.NewClient(kgo.SeedBrokers(brokers...), kgo.ConsumerGroup("tracee-bridge-alerts"), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()), kgo.DisableAutoCommit(), kgo.BlockRebalanceOnPoll())
	if err != nil {
		slog.Error("alert_consumer_init_failed", "error", err)
		os.Exit(1)
	}
	h.alertWG.Add(1)
	go func() { defer h.alertWG.Done(); defer alertClient.Close(); h.runAlerts(ctx, alertClient) }()

	slog.Info("postgres_connected",
		"component", "tracee-bridge/hub",
		"history_available", true)

	return h
}

func ensureTopic(ctx context.Context, adm *kadm.Client, topic string, partitions int32, replicas int16) {
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := adm.CreateTopic(attempt, partitions, replicas, nil, topic)
		cancel()
		if err == nil || errors.Is(err, kerr.TopicAlreadyExists) {
			return
		}
		if ctx.Err() != nil {
			return
		}
		slog.Warn("kafka_topic_ensure_failed", "topic", topic, "partitions", partitions, "replication_factor", replicas, "error", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}
