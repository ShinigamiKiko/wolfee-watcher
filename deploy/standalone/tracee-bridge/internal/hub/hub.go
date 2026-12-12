package hub

import (
	"context"
	"errors"
	"github.com/twmb/franz-go/pkg/kerr"
	"log"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/tracee-bridge/internal/alerter"
)

const (
	streamMaxMem     = int64(50_000)
	historyReplayCap = int64(10_000)
	chanBuf          = 64
	defaultMaxDrops  = int32(256)
	pgOpTimeout      = 3 * time.Second
)

type Hub struct {
	packRepeats        bool
	groups             repeatGroups
	packedSavings      atomic.Int64
	mu                 sync.RWMutex
	clients            map[*client]struct{}
	memHistory         [][]byte
	historyStart       int
	historyCount       int
	historyBytes       int
	historyDisabled    bool
	ctx                context.Context
	producer           *kgo.Client
	produceRecords     func(context.Context, ...*kgo.Record) error
	produceResults     func(context.Context, ...*kgo.Record) kgo.ProduceResults
	publishQuarantined atomic.Uint64
	sseConsumer        *kgo.Client
	kafkaTopic         string
	pool               *pgxpool.Pool

	cntReceived    atomic.Int64
	cntPassed      atomic.Int64
	cntDropped     atomic.Int64
	cntDedup       atomic.Int64
	cntSSEDrops    atomic.Int64
	cntSSEEvict    atomic.Int64
	maxClientDrops int32
	debugLogs      bool

	alerter *alerter.Alerter
}

type client struct {
	ch     chan []byte
	done   chan struct{}
	drops  atomic.Int32
	closed atomic.Bool
}

func newClient(buf int) *client {
	return &client{ch: make(chan []byte, buf), done: make(chan struct{})}
}

func (c *client) close() {
	if c.closed.CompareAndSwap(false, true) {
		close(c.done)
	}
}

type StreamEvent struct {
	ID   string
	Data []byte
}

func New(ctx context.Context, brokers []string, topic string, pgDSN string) *Hub {
	if ctx == nil {
		ctx = context.Background()
	}
	h := &Hub{
		historyDisabled: !envBool("TRACEE_LOCAL_HISTORY", !envBool("KVISIOR_EDGE_ALERTS", false)),
		packRepeats:     envBool("TRACEE_KAFKA_PACK_REPEATS", false),
		clients:         make(map[*client]struct{}),
		maxClientDrops:  int32(envInt("SSE_CLIENT_MAX_DROPS", int(defaultMaxDrops))),
		debugLogs:       envBool("TRACEE_BRIDGE_DEBUG_LOGS", false),
		ctx:             ctx,
		kafkaTopic:      topic,
	}

	producer, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.DefaultProduceTopic(topic),
		kgo.ProducerBatchMaxBytes(10_000_000),
		kgo.ProducerBatchCompression(kgo.ZstdCompression(), kgo.Lz4Compression()),
		kgo.ProducerLinger(5*time.Millisecond),
		kgo.RecordDeliveryTimeout(5*time.Second),
		kgo.RequiredAcks(kgo.AllISRAcks()),
	)
	if err != nil {
		log.Fatalf("[hub] kafka producer init: %v", err)
	}
	h.producer = producer
	slog.Info("kafka_producer_connected",
		"component", "tracee-bridge/hub",
		"brokers", brokers,
		"topic", topic,
		"repeat_packing", h.packRepeats,
		"required_acks", "all_isr")

	partitions := int32(envInt("KAFKA_TOPIC_PARTITIONS", 6))
	replicas := int16(envInt("KAFKA_TOPIC_REPLICATION", -1))
	adm := kadm.NewClient(producer)
	go ensureTopic(ctx, adm, topic, partitions, replicas)
	if pgDSN != "" && os.Getenv("DELIVERY_SPOOL_DIR") != "" {
		go ensureTopic(ctx, adm, topic+"-quarantine", partitions, replicas)
	}

	defer func() {
		if h.pool == nil {
			sseConsumer, err := kgo.NewClient(
				kgo.SeedBrokers(brokers...),
				kgo.ConsumeTopics(topic),
				kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd()),
				kgo.FetchMaxBytes(4<<20),
				kgo.MaxConcurrentFetches(1),
			)
			if err != nil {
				log.Fatalf("[hub] kafka sse consumer init: %v", err)
			}
			h.sseConsumer = sseConsumer
			go h.sseFanOutLoop()
		}
		go h.logFunnelLoop()
		if (h.pool != nil && os.Getenv("DELIVERY_SPOOL_DIR") != "") || os.Getenv("KVISIOR_EDGE_ALERTS") == "true" {
			go h.runAlerts(brokers, topic)
		} else {
			slog.Error("alert_consumer_disabled", "reason", "persistent storage and postgres are required")
		}
	}()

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
	// Keep a reconnecting pool even when PostgreSQL/schema is not ready yet.
	// Capture must not depend on a database being available at bridge startup.
	h.pool = pool
	h.alerter = alerter.New(ctx, pool)
	slog.Info("postgres_pool_configured", "component", "tracee-bridge/hub")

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
