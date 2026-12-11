package consumer

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/wolfee-watcher/pkg/alerts/runtimepolicy"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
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
	KindHoneypotProbe    AnomalyKind = "honeypot_probe"
)

type AnomalyEvent struct {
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
}

type memfdState struct {
	ts  time.Time
	pid string
}

type Consumer struct {
	cluster   string
	kafka     *kgo.Client
	pool      *pgxpool.Pool
	bcast     *broadcast.Hub
	base      *baseline.Store
	check     *checker.Checker
	recon     *recon.Detector
	enrich    *enricher.Enricher
	traps     *trapIndex
	fwd       *alertspkg.Forwarder
	processed atomic.Int64
	anomalies atomic.Int64

	emitFailures   atomic.Int64
	clusterNames   alertspkg.ClusterNameCache
	fallbackLogged atomic.Int64

	lastRecordAt  atomic.Int64
	heartbeatOnce sync.Once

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
	opts := []kgo.Opt{
		kgo.SeedBrokers(brokers...),
		kgo.ConsumerGroup("anomaly-v1"),
		kgo.FetchMaxBytes(8 << 20),
		kgo.MaxConcurrentFetches(2),
		kgo.ConsumeTopics(topic),

		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(),
		kgo.BlockRebalanceOnPoll(),

		kgo.OnPartitionsAssigned(func(_ context.Context, _ *kgo.Client, assigned map[string][]int32) {
			slog.Info("kafka_partitions_assigned",
				"component", "anomaly-detector/consumer",
				"assigned", assigned)
		}),
		kgo.OnPartitionsRevoked(func(_ context.Context, _ *kgo.Client, revoked map[string][]int32) {
			slog.Info("kafka_partitions_revoked",
				"component", "anomaly-detector/consumer",
				"revoked", revoked)
		}),
	}
	if dial != nil {
		opts = append(opts, kgo.Dialer(dial))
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

	c := &Consumer{cluster: cluster,
		kafka:     kafkaClient,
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
	const interval = 60 * time.Second
	const silentWarn = 5 * time.Minute
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var lastProcessed int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			processed := c.processed.Load()
			delta := processed - lastProcessed
			lastProcessed = processed
			lastNano := c.lastRecordAt.Load()
			if lastNano == 0 {
				slog.Info("consumer_heartbeat_no_records",
					"component", "anomaly-detector/consumer",
					"processed", processed,
					"anomalies", c.anomalies.Load())
				continue
			}
			silent := time.Since(time.Unix(0, lastNano))
			if delta == 0 && silent > silentWarn {
				slog.Warn("consumer_heartbeat_silent",
					"component", "anomaly-detector/consumer",
					"silent_for", silent.Truncate(time.Second).String(),
					"processed", processed,
					"anomalies", c.anomalies.Load())
				continue
			}
			slog.Info("consumer_heartbeat",
				"component", "anomaly-detector/consumer",
				"records_delta", delta,
				"interval", interval.String(),
				"processed", processed,
				"anomalies", c.anomalies.Load(),
				"last_record_age", silent.Truncate(time.Second).String())
		}
	}
}

func (c *Consumer) Run(ctx context.Context) error {
	c.heartbeatOnce.Do(func() { go c.heartbeat(ctx) })
	slog.Info("kafka_consumer_started",
		"component", "anomaly-detector/consumer",
		"group", "anomaly-v1")
	for {
		fetches := c.kafka.PollRecords(ctx, 1024)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		errs := fetches.Errors()
		for _, e := range errs {
			slog.Warn("kafka_poll_failed",
				"component", "anomaly-detector/consumer",
				"topic", e.Topic,
				"partition", e.Partition,
				"error", e.Err)
		}
		for it := fetches.RecordIter(); !it.Done(); {
			r := it.Next()
			if err := runtimewire.Visit(r, func(child *kgo.Record) error {
				c.processed.Add(1)
				c.lastRecordAt.Store(time.Now().UnixNano())
				return c.persistRecord(ctx, child)
			}); err != nil {
				c.kafka.AllowRebalance()
				return err
			}
		}
		if !fetches.Empty() {
			if err := c.kafka.CommitUncommittedOffsets(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("offset_commit_failed", "component", "anomaly-detector/consumer", "error", err)
			}
		}
		c.kafka.AllowRebalance()
		if fetches.Empty() && len(errs) > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
	}
}

func (c *Consumer) persistRecord(ctx context.Context, r *kgo.Record) error {
	// Evaluation can consume correlation state. Keep its results until every write succeeds.
	for _, a := range c.evaluateRaw(ctx, r.Value) {
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			ruleID, err := runtimepolicy.FirstMatch(ctx, c.pool, r.Value)
			if err == nil {
				a.PolicyID = ruleID
				if !a.groupable() && c.isDuplicate(a) {
					break
				}
				if ruleID != "" {
					if a.groupable() {
						err = c.emitGrouped(ctx, a, r)
					} else {
						err = c.emit(ctx, a, r)
					}
				} else {
					a.ID = fmt.Sprintf("%s:%d:%s:%s", r.Topic, r.Partition, runtimewire.OffsetID(r), a.Kind)
					if a.groupable() && !c.liveOccurrence(a, r) {
						break
					}
					var data []byte
					data, err = json.Marshal(a)
					if err == nil {
						c.bcast.Broadcast(data)
					}
				}
			}
			if err == nil {
				if !a.groupable() {
					c.markEmitted(a)
				}
				c.anomalies.Add(1)
				break
			}

			c.emitFailures.Add(1)
			slog.Error("anomaly_persist_failed", "topic", r.Topic, "partition", r.Partition, "offset", r.Offset, "kind", a.Kind, "error", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
	}
	return nil
}

func (c *Consumer) Stats() (processed, anomalies int64) {
	return c.processed.Load(), c.anomalies.Load()
}

func (c *Consumer) DeliveryStats() (emitFailures, alertsPersisted, alertsLost int64) {
	return c.emitFailures.Load(), c.fallbackLogged.Load(), 0
}
