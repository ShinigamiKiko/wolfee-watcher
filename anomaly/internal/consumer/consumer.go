package consumer

import (
	"context"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"
	alertspkg "github.com/wolfee-watcher/pkg/alerts"

	"github.com/wolfee-watcher/anomaly-detector/internal/baseline"
	"github.com/wolfee-watcher/anomaly-detector/internal/broadcast"
	"github.com/wolfee-watcher/anomaly-detector/internal/checker"
	"github.com/wolfee-watcher/anomaly-detector/internal/enricher"
	"github.com/wolfee-watcher/anomaly-detector/internal/recon"
	"github.com/wolfee-watcher/pkg/env"
	"github.com/wolfee-watcher/pkg/mtls"
)

const filelessWindow = 30 * time.Second

var ignoredNamespaces = map[string]bool{
	mtls.Namespace():  true,
	"kube-system":     true,
	"kube-public":     true,
	"kube-node-lease": true,
	"calico-system":   true,
	"cert-manager":    true,
	"metallb-system":  true,
}

type AnomalyKind string

const (
	KindPolicyBlocked    AnomalyKind = "policy_blocked"
	KindUnauthorizedFlow AnomalyKind = "unauthorized_flow"
	KindPortScan         AnomalyKind = "port_scan"
	KindSuspiciousPort   AnomalyKind = "suspicious_port"
	KindRawSocket        AnomalyKind = "raw_socket"
	KindSuspiciousBind   AnomalyKind = "suspicious_bind"
	KindUnexpectedListen AnomalyKind = "unexpected_listen"
	KindProcessInjection AnomalyKind = "process_injection"
	KindFilelessExec     AnomalyKind = "fileless_exec"
	KindKernelModuleLoad AnomalyKind = "kernel_module_load"
	KindEBPFLoad         AnomalyKind = "ebpf_load"
	KindContainerEscape  AnomalyKind = "container_escape"
	KindPrivEscalation   AnomalyKind = "privilege_escalation"
	KindIOUring          AnomalyKind = "io_uring"
	KindUnexpectedBinary AnomalyKind = "unexpected_binary"
	KindBinaryTampering  AnomalyKind = "binary_tampering"
	KindSensitiveOpen    AnomalyKind = "sensitive_file_open"
	KindSensitiveRead    AnomalyKind = "sensitive_file_read"
	KindReadCheck        AnomalyKind = "sensitive_file_permission"
	KindContainerRecon   AnomalyKind = "container_recon"
	KindHoneypotProbe    AnomalyKind = "honeypot_probe"
)

type AnomalyEvent struct {
	Revision         string      `json:"revision,omitempty"`
	SourceID         string      `json:"-"`
	contextSignature string      // command or socket descriptor used only for grouping
	Occurrences      int64       `json:"occurrences,omitempty"`
	LastSeen         *time.Time  `json:"last_seen,omitempty"`
	PodUID           string      `json:"src_pod_uid,omitempty"`
	ContainerID      string      `json:"src_container_id,omitempty"`
	Parent           string      `json:"src_parent,omitempty"`
	PolicyID         string      `json:"policyId,omitempty"`
	ID               string      `json:"id"`
	Ts               time.Time   `json:"ts"`
	Kind             AnomalyKind `json:"kind"`

	SrcNamespace      string `json:"src_namespace"`
	SrcDeployment     string `json:"src_deployment"`
	SrcPod            string `json:"src_pod"`
	SrcNode           string `json:"src_node"`
	SrcProcess        string `json:"src_process"`
	SrcIP             string `json:"src_ip,omitempty"`
	SrcContainer      string `json:"src_container,omitempty"`
	SrcServiceAccount string `json:"src_service_account,omitempty"`
	SrcPID            string `json:"src_pid,omitempty"`
	SrcUID            string `json:"src_uid,omitempty"`
	SrcCmdline        string `json:"src_cmdline,omitempty"`

	HoneypotID      string `json:"honeypot_id,omitempty"`
	HoneypotName    string `json:"honeypot_name,omitempty"`
	HoneypotService string `json:"honeypot_service,omitempty"`
	HoneypotKind    string `json:"honeypot_kind,omitempty"`

	DstIP      string `json:"dst_ip,omitempty"`
	DstPort    uint32 `json:"dst_port,omitempty"`
	DstService string `json:"dst_service,omitempty"`
	DstNS      string `json:"dst_namespace,omitempty"`
	Protocol   string `json:"protocol,omitempty"`

	ScannedPorts []uint32 `json:"scanned_ports,omitempty"`
	PortCount    int      `json:"port_count,omitempty"`
	PortLabel    string   `json:"port_label,omitempty"`
	WindowSec    int      `json:"window_sec,omitempty"`

	Syscall       string `json:"syscall,omitempty"`
	EventKind     string `json:"event_kind,omitempty"`
	BaselineState string `json:"baseline_state,omitempty"`
	Detail        string `json:"detail,omitempty"`
	FilePath      string `json:"file_path,omitempty"`
	OpenResult    string `json:"open_result,omitempty"`
	ReadResult    string `json:"read_result,omitempty"`
	ReadBytes     int64  `json:"read_bytes,omitempty"`
}

type memfdState struct {
	observedAt time.Time
	ts         time.Time
	pid        string
}

type Consumer struct {
	delivery     deliveryState
	recovery     contextRecovery
	dlqTopic     string
	liveReceipts occurrenceCache
	cluster      string
	kafka        *kgo.Client
	pool         *pgxpool.Pool
	bcast        *broadcast.Hub
	base         *baseline.Store
	check        *checker.Checker
	recon        *recon.Detector
	enrich       *enricher.Enricher
	traps        *trapIndex
	fwd          *alertspkg.Forwarder
	processed    atomic.Int64
	anomalies    atomic.Int64

	emitFailures   atomic.Int64
	clusterNames   alertspkg.ClusterNameCache
	fallbackLogged atomic.Int64

	lastRecordAt atomic.Int64

	memfdMu    sync.Mutex
	memfdSeen  map[string]memfdState
	liveGroups map[string]liveGroup
	liveSweep  time.Time
	dedupMu    sync.Mutex
	dedupSeen  map[string]time.Time
	debugLogs  bool
	ctx        context.Context
}

func (c *Consumer) Close() {
	c.kafka.CloseAllowingRebalance()
	c.fwd.Close()
}

func New(ctx context.Context, brokers []string, topic string, pool *pgxpool.Pool, base *baseline.Store,
	chk *checker.Checker, enr *enricher.Enricher, bcast *broadcast.Hub) *Consumer {
	return NewForCluster(ctx, brokers, topic, pool, base, chk, enr, bcast, mtls.ClusterID(), nil)
}
func NewForCluster(ctx context.Context, brokers []string, topic string, pool *pgxpool.Pool, base *baseline.Store, chk *checker.Checker, enr *enricher.Enricher, bcast *broadcast.Hub, cluster string, dial func(context.Context, string, string) (net.Conn, error)) *Consumer {
	c := &Consumer{cluster: cluster,
		dlqTopic:  quarantineTopic(topic),
		pool:      pool,
		bcast:     bcast,
		base:      base,
		check:     chk,
		recon:     recon.New(),
		enrich:    enr,
		traps:     &trapIndex{pool: pool, cluster: cluster, byIP: map[string]trap{}},
		fwd:       alertspkg.NewForwarder(),
		memfdSeen: make(map[string]memfdState),
		dedupSeen: make(map[string]time.Time),
		debugLogs: env.Bool("ANOMALY_DEBUG_LOGS", false),
		ctx:       ctx,
	}
	c.recovery.clientOptions = []kgo.Opt{kgo.SeedBrokers(brokers...)}
	opts := []kgo.Opt{
		kgo.WithHooks(&c.delivery),
		kgo.ProducerBatchMaxBytes(10_000_000),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.RecordDeliveryTimeout(attemptTimeout),
		kgo.AllowAutoTopicCreation(),
		kgo.SeedBrokers(brokers...),
		kgo.ConsumerGroup("anomaly-v1"),
		kgo.FetchMaxBytes(8 << 20),
		kgo.MaxConcurrentFetches(2),
		kgo.ConsumeTopics(topic),

		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(),
		kgo.BlockRebalanceOnPoll(),

		kgo.OnPartitionsAssigned(func(_ context.Context, _ *kgo.Client, assigned map[string][]int32) {
			c.recovery.assign(assigned[topic])
			c.delivery.assigned.Add(int64(len(assigned[topic])))

			slog.Info("kafka_partitions_assigned",
				"component", "anomaly-detector/consumer",
				"assigned", assigned)
		}),
		kgo.OnPartitionsLost(func(_ context.Context, _ *kgo.Client, lost map[string][]int32) {
			c.delivery.assigned.Store(0)
			slog.Warn("kafka_partitions_lost", "cluster", cluster, "lost", lost)
		}),
		kgo.OnPartitionsRevoked(func(_ context.Context, _ *kgo.Client, revoked map[string][]int32) {
			c.delivery.assigned.Add(-int64(len(revoked[topic])))
			slog.Info("kafka_partitions_revoked",
				"component", "anomaly-detector/consumer",
				"revoked", revoked)
		}),
	}
	if dial != nil {
		opts = append(opts, kgo.Dialer(dial))
		c.recovery.clientOptions = append(c.recovery.clientOptions, kgo.Dialer(dial))
	}
	kafkaClient, err := kgo.NewClient(opts...)
	if err != nil {
		slog.Error("kafka_client_failed", "component", "anomaly-detector/consumer", "error", err)
		os.Exit(1)
	}
	slog.Info("kafka_consumer_configured",
		"component", "anomaly-detector/consumer",
		"group", "anomaly-v1",
		"brokers", brokers,
		"topic", topic)

	c.kafka = kafkaClient
	c.fwd.OnDeliveryFailed(c.logCommittedAlerts)
	c.fwd.SpillWhenFull()
	go c.cleanupMemfd()
	return c
}

// The alerts are already durable. Only the structured log needs a local fallback.
func (c *Consumer) logCommittedAlerts(batch []alertspkg.AlertLog) {
	clusterID := c.cluster
	name := c.clusterNames.Resolve(context.Background(), c.pool, clusterID)
	for _, al := range batch {
		al.ClusterID, al.ClusterName = clusterID, name
		alertspkg.LogSecurityAlert(context.Background(), "anomaly-detector/alert-fallback", al)
		c.fallbackLogged.Add(1)
	}
}

func (c *Consumer) heartbeat(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ready, stats := c.DeliveryHealth()
			slog.Info("consumer_heartbeat", "component", "anomaly-detector/consumer", "cluster", c.cluster, "ready", ready, "delivery", stats)
		}
	}
}

func (c *Consumer) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.delivery.running.Store(true)
	defer c.delivery.running.Store(false)
	go c.heartbeat(ctx)
	slog.Info("kafka_consumer_started", "component", "anomaly-detector/consumer", "cluster", c.cluster, "group", "anomaly-v1")
	for {
		fetches := c.kafka.PollRecords(ctx, 1024)
		if ctx.Err() != nil || fetches.IsClientClosed() {
			c.kafka.AllowRebalance()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return kgo.ErrClientClosed
		}
		errs := fetches.Errors()
		for _, e := range errs {
			c.delivery.fetchErrors.Add(1)
			c.delivery.fetchFailed(time.Now())
			slog.Warn("kafka_poll_failed", "cluster", c.cluster, "topic", e.Topic, "partition", e.Partition, "error", e.Err)
		}
		if len(errs) == 0 {
			c.delivery.fetchFailedSince.Store(0)
		}
		c.restoreContext(ctx, fetches)
		err := c.deliverBatch(ctx, fetches, c.base.Flush, c.kafka.CommitUncommittedOffsets, confirmedProducer(c.kafka.Produce))
		c.kafka.AllowRebalance()
		if err != nil {
			if !lostGeneration(err) || ctx.Err() != nil {
				return err
			}
			// A fenced generation cannot commit. Release the rebalance and replay
			// from the group's last confirmed offset under the new generation.
			continue
		}
		if fetches.Empty() && len(errs) > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
	}
}

func (c *Consumer) Stats() (processed, anomalies int64) {
	return c.processed.Load(), c.anomalies.Load()
}

func (c *Consumer) DeliveryStats() (emitFailures, alertsPersisted int64) {
	return c.emitFailures.Load(), c.fallbackLogged.Load()
}
