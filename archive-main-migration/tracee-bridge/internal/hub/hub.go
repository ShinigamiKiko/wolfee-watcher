package hub

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/pkg/env"
	"github.com/wolfee-watcher/tracee-bridge/internal/alerter"
)

const (
	streamMaxMem           = int64(50_000)
	historyReplayCap       = int64(10_000)
	defaultDedupTTL        = 5 * time.Minute
	defaultDedupMaxEntries = 100_000
	defaultHistoryBackfill = 5_000

	defaultKafkaDeliveryTimeout = 2 * time.Minute
	defaultKafkaMaxBuffered     = 20_000
)

var alwaysPass = map[string]bool{
	"connect": true, "bind": true,
	"accept": true, "accept4": true,
	"sendto": true,
	"dup2":   true, "dup3": true,
	"execve": true, "execveat": true, "sched_process_exec": true,
	"ptrace": true, "process_vm_writev": true,
	"memfd_create": true, "bpf": true,
	"socket": true,
	"mmap":   true, "mprotect": true,
	"init_module": true, "finit_module": true, "module_load": true,
	"pivot_root": true, "unshare": true, "setns": true,
	"chroot": true, "mount": true, "umount2": true,
	"security_sb_mount": true,
	"setuid":            true, "setgid": true,
	"setreuid": true, "setresuid": true, "setresgid": true,
	"capset": true,
	"open":   true, "openat": true,
	"io_uring_setup": true, "io_uring_enter": true, "io_uring_register": true,

	"sched_process_fork": true, "sched_process_exit": true,
	"task_rename": true, "sched_switch": true, "module_free": true,
	"cgroup_mkdir": true, "cgroup_rmdir": true, "cgroup_attach_task": true,

	"clone": true, "kill": true, "chdir": true, "openat2": true,

	"security_file_open": true, "security_inode_unlink": true,
	"security_inode_rename": true, "security_inode_symlink": true,
	"security_inode_mknod": true,
	"security_bprm_check":  true, "security_mmap_file": true,
	"security_file_mprotect":     true,
	"security_socket_create":     true,
	"security_socket_connect":    true,
	"security_socket_bind":       true,
	"security_socket_accept":     true,
	"security_socket_listen":     true,
	"security_socket_setsockopt": true,
	"security_bpf":               true,
	"security_bpf_map":           true,
	"security_kernel_read_file":  true,
}

var neverDedup = map[string]bool{
	"ptrace": true, "process_vm_writev": true,
	"init_module": true, "finit_module": true, "module_load": true,
	"bpf": true, "security_bpf": true, "security_bpf_map": true,
	"memfd_create": true,
	"pivot_root":   true, "unshare": true, "setns": true, "chroot": true,
	"mount": true, "umount2": true, "security_sb_mount": true,
	"setuid": true, "setgid": true, "setreuid": true, "setresuid": true, "setresgid": true,
	"capset":         true,
	"io_uring_setup": true, "io_uring_register": true,
	"security_inode_rename": true, "security_inode_unlink": true,
	"security_inode_mknod": true, "security_inode_symlink": true,
	"security_kernel_read_file": true,
}

func isLSMHook(sc string) bool {
	return strings.HasPrefix(sc, "security_")
}

type Hub struct {
	mu              sync.RWMutex
	memHistory      [][]byte
	dedupMu         sync.Mutex
	dedup           map[string]time.Time
	dedupTTL        time.Duration
	dedupMaxEntries int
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
				"impact", "buffered_events_lost")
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
	if h.alerter != nil {
		h.alerter.Close()
	}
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
		kgo.ProducerBatchMaxBytes(1_000_000),
		kgo.RecordDeliveryTimeout(deliveryTimeout),
		kgo.MaxBufferedRecords(maxBuffered),
		kgo.RequiredAcks(kgo.AllISRAcks()),
	)
}

func New(ctx context.Context, brokers []string, topic string, pgDSN string) *Hub {
	if ctx == nil {
		ctx = context.Background()
	}
	dedupTTL := time.Duration(env.NonNegInt("HUB_DEDUP_TTL_SEC", int(defaultDedupTTL.Seconds()))) * time.Second
	h := &Hub{
		dedup:           make(map[string]time.Time),
		dedupTTL:        dedupTTL,
		dedupMaxEntries: env.Int("HUB_DEDUP_MAX_ENTRIES", defaultDedupMaxEntries),
		debugLogs:       env.Bool("TRACEE_BRIDGE_DEBUG_LOGS", false),
		ctx:             ctx,
		kafkaTopic:      topic,
		startedAt:       time.Now(),
	}
	if dedupTTL > 0 {
		go h.dedupSweepLoop()
	}
	slog.Info("dedup_configured",
		"component", "tracee-bridge/hub",
		"ttl", dedupTTL.String(),
		"max_entries", h.dedupMaxEntries,
		"exempt_syscalls", len(neverDedup))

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
		"required_acks", "all_isr",
		"delivery_timeout", deliveryTimeout.String(),
		"max_buffered_records", maxBuffered)

	go func() {
		ctxC, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		adm := kadm.NewClient(producer)
		partitions := int32(env.Int("KAFKA_TOPIC_PARTITIONS", 6))
		replicas := int16(env.Int("KAFKA_TOPIC_REPLICATION", -1))
		if _, err := adm.CreateTopic(ctxC, partitions, replicas, nil, topic); err != nil {
			if !strings.Contains(err.Error(), "TOPIC_ALREADY_EXISTS") {
				slog.Warn("kafka_topic_ensure_failed",
					"component", "tracee-bridge/hub",
					"topic", topic,
					"partitions", partitions,
					"replication_factor", replicas,
					"error", err)
			}
		}
	}()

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
	go h.historyLoop()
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
		pool.Close()
		h.alerter = alerter.New(ctx, nil)
		return h
	}
	h.pool = pool
	h.alerter = alerter.New(ctx, pool)
	slog.Info("postgres_connected",
		"component", "tracee-bridge/hub",
		"history_available", true)

	return h
}
