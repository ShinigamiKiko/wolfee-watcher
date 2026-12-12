package kafka

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/pkg/alerts/runtimepolicy"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"github.com/wolfee-watcher/pkg/env"
)

const (
	consumerGroup        = "kvisior-tracee"
	rulesRefreshEvery    = 30 * time.Second
	rulesStaleWarnAfter  = 5 * time.Minute
	liveMalformedLogName = "live_consumer"
	writeTimeout         = 5 * time.Second
	writeRetryMin        = time.Second
	writeRetryMax        = 30 * time.Second
)

type Consumer struct {
	agent            *agentDelivery
	delivery         deliveryStats
	progress         runtimeProgress
	captureEdgeWatch bool
	warmWatch        func(context.Context)
	rejected         atomic.Int64
	cluster          string
	refreshMu        sync.Mutex
	client           *kgo.Client
	pub              hub.Publisher
	matcher          *rules.Matcher
	store            *store.Store
	watch            *podwatch.Manager

	debugLogs        bool
	rulesLoaded      atomic.Bool
	lastSyscallRules atomic.Int64
	lastRulesOK      atomic.Int64

	dlqTopic     string
	malformed    atomic.Int64
	dlqDelivered atomic.Int64
	dlqFailed    atomic.Int64
}

func New(brokers []string, topic string, pub hub.Publisher, m *rules.Matcher, st *store.Store, watch *podwatch.Manager) (*Consumer, error) {
	return newConsumer(clusterctx.Local(), brokers, topic, consumerGroup, pub, m, st, watch)
}

func newConsumer(cluster string, brokers []string, topic, group string, pub hub.Publisher, m *rules.Matcher, st *store.Store, watch *podwatch.Manager, extra ...kgo.Opt) (*Consumer, error) {
	if st == nil {
		return nil, fmt.Errorf("kafka processing requires persistent storage")
	}
	c := &Consumer{cluster: cluster, pub: pub, matcher: m, store: st, watch: watch, debugLogs: env.Bool("KVISIOR_KAFKA_DEBUG_LOGS", false)}
	opts := append(FetchLimits(),
		kgo.WithHooks(&c.progress),
		kgo.OnPartitionsAssigned(func(_ context.Context, _ *kgo.Client, ps map[string][]int32) {
			c.progress.partitions.Add(int64(len(ps[topic])))
		}),
		kgo.OnPartitionsRevoked(func(_ context.Context, _ *kgo.Client, ps map[string][]int32) {
			c.progress.partitions.Add(-int64(len(ps[topic])))
		}),
		kgo.OnPartitionsLost(func(_ context.Context, _ *kgo.Client, _ map[string][]int32) { c.progress.partitions.Store(0) }),
		kgo.SeedBrokers(brokers...),
		kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.ProducerBatchMaxBytes(10_000_000),
		kgo.AllowAutoTopicCreation(),
		kgo.DisableAutoCommit(),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.BlockRebalanceOnPoll(),
	)
	cl, err := kgo.NewClient(append(opts, extra...)...)
	if err != nil {
		return nil, fmt.Errorf("kafka consumer: %w", err)
	}
	dlqTopic := os.Getenv("KAFKA_DLQ_TOPIC")
	if dlqTopic == "" {
		dlqTopic = topic + "-quarantine"
	}
	if dlqTopic == topic {
		cl.Close()
		return nil, fmt.Errorf("quarantine topic must differ from runtime topic")
	}
	c.client, c.dlqTopic = cl, dlqTopic
	return c, nil
}

var (
	liveMalformed   atomic.Int64
	liveMalfLogLast atomic.Int64
)

func reportLiveMalformed(raw []byte) {
	total := liveMalformed.Add(1)
	now := time.Now()
	last := liveMalfLogLast.Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < time.Minute {
		return
	}
	if !liveMalfLogLast.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	preview := raw
	if len(preview) > 256 {
		preview = preview[:256]
	}
	slog.Error("malformed_event_skipped",
		"component", "kvisior/kafka-live",
		"source", liveMalformedLogName,
		"malformed_total", total,
		"bytes", len(raw),
		"preview", string(preview))
}

func LiveMalformedCount() int64 { return liveMalformed.Load() }

func (c *Consumer) MalformedStats() (malformed, dlqDelivered, dlqFailed int64) {
	return c.malformed.Load(), c.dlqDelivered.Load(), c.dlqFailed.Load()
}

func (c *Consumer) RulesStaleFor() time.Duration {
	last := c.lastRulesOK.Load()
	if last == 0 {
		return 0
	}
	return time.Since(time.Unix(0, last))
}

func RunLive(ctx context.Context, brokers []string, topic string, h *hub.Hub, pw *podwatch.Manager, m *rules.Matcher) {
	cl, err := kgo.NewClient(append(FetchLimits(),
		kgo.SeedBrokers(brokers...),
		kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd()),
	)...)
	if err != nil {
		slog.Warn("live_consumer_init_failed",
			"component", "kvisior/kafka-live",
			"topic", topic,
			"error", err,
			"live_feed_enabled", false)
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
				slog.Warn("live_consumer_poll_failed",
					"component", "kvisior/kafka-live",
					"topic", fe.Topic,
					"partition", fe.Partition,
					"error", fe.Err)
			}
		}
		runtimewire.Each(fetches, func(r *kgo.Record) {
			raw := r.Value
			var ev map[string]any
			if json.Unmarshal(raw, &ev) != nil {
				reportLiveMalformed(raw)
				return
			}
			sc, _ := ev["syscall"].(string)
			kind := eventKindFromMap(ev, sc)
			ns, _ := ev["namespace"].(string)
			pod, _ := ev["pod"].(string)

			watched := pw != nil && sc != "" && pw.ShouldCapture(ns, pod, kind, sc)
			if pw != nil {
				podUID, _ := ev["pod_uid"].(string)
				if podUID == "" {
					podUID, _ = ev["podUID"].(string)
				}
				if watched {
					pw.Add(ns, pod, podUID, kind, sc, json.RawMessage(raw), runtimepolicy.EventTime(ev, r.Timestamp))
				}
			}

		})
	}
}

func (c *Consumer) Run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.progress.running.Store(true)
	defer c.progress.running.Store(false)
	go c.logDelivery(ctx)
	rulesTick := time.NewTicker(rulesRefreshEvery)
	defer rulesTick.Stop()
	defer c.client.CloseAllowingRebalance()

	c.refreshRules(ctx)
	for !c.rulesLoaded.Load() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
			c.refreshRules(ctx)
		}
	}
	if c.watch != nil {
		for {
			loadCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := c.watch.Load(loadCtx)
			cancel()
			if err == nil {
				break
			}
			slog.Warn("podwatch_load_failed_before_consumption", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}

	if c.warmWatch != nil {
		go c.warmWatch(ctx)
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-rulesTick.C:
				c.refreshRules(ctx)
			}
		}
	}()

	for {
		if ctx.Err() != nil {
			return
		}
		fetches, idle := c.progress.poll(ctx, c.client, 256)
		if idle {
			c.client.AllowRebalance()
			continue
		}
		if ctx.Err() != nil || fetches.IsClientClosed() {
			c.client.AllowRebalance()
			return
		}
		if !fetches.Empty() {
			c.progress.pending.Store(time.Now().UnixNano())
		}
		if len(fetches.Errors()) > 0 {
			c.progress.failedFetch.CompareAndSwap(0, time.Now().UnixNano())
		} else {
			c.progress.failedFetch.Store(0)
		}
		for !fetches.Empty() && !c.refreshRules(ctx) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
		if errs := fetches.Errors(); len(errs) > 0 {
			for _, e := range errs {
				if ctx.Err() == nil {
					slog.Warn("consumer_poll_failed",
						"component", "kvisior/kafka",
						"topic", e.Topic,
						"partition", e.Partition,
						"error", e.Err)
				}
			}
		}

		// Every replica reads the shared selections before deciding which records
		// to keep. Without this, an update routed to another replica is missed.
		if c.watch != nil && !c.captureEdgeWatch && !fetches.Empty() {
			for ctx.Err() == nil {
				loadCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				err := c.watch.Load(loadCtx)
				cancel()
				if err == nil {
					break
				}
				slog.Warn("podwatch_refresh_failed_before_consumption", "error", err)
				select {
				case <-ctx.Done():
					c.client.AllowRebalance()
					return
				case <-time.After(time.Second):
				}
			}
		}

		var processErr error
		runtimewire.Each(fetches, func(r *kgo.Record) {
			if processErr != nil {
				return
			}
			c.progress.pending.Store(time.Now().UnixNano())
			processErr = c.handleRecord(ctx, r)
		})
		if processErr != nil {
			c.client.AllowRebalance()
			return
		}

		if !fetches.Empty() {
			c.progress.pending.Store(time.Now().UnixNano())
			if err := c.commitRuntime(ctx, c.client.CommitUncommittedOffsets); err != nil && !agentGenerationLost(err) {
				c.client.AllowRebalance()
				return
			}
			c.progress.pending.Store(0)
		}
		c.client.AllowRebalance()
	}
}

// Keep a failed commit pending even when this was the last record on an
// otherwise idle partition. An expired generation instead needs a rejoin.
func (c *Consumer) commitRuntime(ctx context.Context, commit func(context.Context) error) error {
	for ctx.Err() == nil {
		attempt, stop := context.WithTimeout(ctx, writeTimeout)
		err := commit(attempt)
		stop()
		if err == nil {
			c.progress.failedCommit.Store(0)
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.progress.failedCommit.CompareAndSwap(0, time.Now().UnixNano())
		c.delivery.commitErrors.Add(1)
		slog.Warn("offset_commit_failed", "component", "kvisior/kafka", "cluster", c.cluster, "error", err)
		if agentGenerationLost(err) || errors.Is(err, kgo.ErrClientClosed) {
			return err
		}
		if !agentRetry(ctx) {
			return ctx.Err()
		}
	}
	return ctx.Err()
}

type sysViolSSE struct {
	rules.Violation
	Fingerprint string `json:"fingerprint"`
}

func (c *Consumer) processRecord(ctx context.Context, raw []byte) error {
	return c.processRecordAt(ctx, raw, time.Time{})
}

func (c *Consumer) processRecordAt(ctx context.Context, raw []byte, stamp time.Time) error {
	var ev map[string]any
	if err := json.Unmarshal(raw, &ev); err != nil || stringField(ev, "syscall") == "" {
		return errMalformed
	}
	stamp = runtimepolicy.EventTime(ev, stamp)
	sc := stringField(ev, "syscall")
	ns := stringField(ev, "namespace")
	pod := stringField(ev, "pod")

	if c.captureEdgeWatch {
		kind := eventKindFromMap(ev, sc)
		if c.watch.ShouldCapture(ns, pod, kind, sc) {
			uid := stringField(ev, "pod_uid")
			if uid == "" {
				uid = stringField(ev, "podUID")
			}
			c.watch.Add(ns, pod, uid, kind, sc, json.RawMessage(raw), stamp)
		}
	}
	matches := c.matcher.MatchAt(ev, stamp)
	selected := shouldPersistRuntimeEvent(sc, len(matches) > 0)
	if selected {
		c.delivery.selected.Add(1)
	}
	stored := json.RawMessage(raw)
	if selected && c.store != nil {
		if err := c.retryWrite(ctx, "binary_event_write_failed", []any{"namespace", ns, "pod", pod}, func(wCtx context.Context) error {
			var err error
			stored, err = c.store.Cluster(c.cluster).PersistSelectedRuntimeEventAt(wCtx, raw, stamp)
			return err
		}); err != nil {
			return err
		}
	}

	if selected && len(stored) > 0 {
		if c.store != nil {
			c.delivery.saved.Add(1)
		}
		c.pub.Publish(hub.Event{Cluster: c.cluster, Type: "tracee_event", Data: stored})
	}
	if c.debugLogs && len(matches) > 0 {
		slog.Info("rule_matches_found",
			"component", "kvisior/kafka",
			"matches", len(matches),
			"namespace", ev["namespace"],
			"pod", ev["pod"])
	}
	for _, v := range matches {
		fp := store.Fingerprint(c.cluster, v.RuleID, ns, pod, stringField(ev, "node"))

		ruleID, ruleName, sev := v.RuleID, v.Rule, v.Sev
		rawCopy := append(json.RawMessage(nil), raw...)
		if c.store != nil {
			publish, err := c.writeViolation(ctx, ruleID, ruleName, sev, ns, pod, fp, rawCopy, stamp)
			if err != nil {
				return err
			}
			if !publish {
				continue
			}
		}

		sseData, _ := json.Marshal(sysViolSSE{Violation: v, Fingerprint: fp})
		c.pub.Publish(hub.Event{Cluster: c.cluster, Type: "violation", Data: sseData})
	}
	c.processedCall(ev)
	return nil
}

func shouldPersistRuntimeEvent(syscall string, matchesPolicy bool) bool {
	return rules.IsBinaryExec(syscall) || matchesPolicy
}

func stringField(ev map[string]any, key string) string {
	value, _ := ev[key].(string)
	return value
}

func (c *Consumer) writeViolation(ctx context.Context, ruleID, ruleName, sev, ns, pod, fp string, raw json.RawMessage, stamp time.Time) (bool, error) {
	var publish bool
	err := c.retryWrite(ctx, "violation_write_failed", []any{"rule", ruleID, "namespace", ns, "pod", pod}, func(wCtx context.Context) error {
		var err error
		publish, err = c.store.Cluster(c.cluster).WriteViolationAt(wCtx, "syscall", ruleID, ruleName, sev, ns, pod, fp, raw, stamp)
		return err
	})
	return publish, err
}

func (c *Consumer) retryWrite(ctx context.Context, what string, attrs []any, write func(context.Context) error) error {
	backoff := writeRetryMin
	for attempt := 1; ; attempt++ {
		wCtx, cancel := context.WithTimeout(ctx, writeTimeout)
		err := write(wCtx)
		cancel()
		if err == nil {
			return nil
		}
		if permanentRecordError(err) != "" {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.delivery.retries.Add(1)
		slog.Error(what, append([]any{
			"component", "kvisior/kafka",
			"attempt", attempt,
			"retry_in", backoff.String(),
			"error", err}, attrs...)...)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, writeRetryMax)
	}
}

func (c *Consumer) refreshRules(ctx context.Context) bool {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	if c.store == nil {
		return false
	}
	rCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	syscallRules, err := c.store.LoadRuntimeRules(rCtx)
	if err != nil {
		stale := c.RulesStaleFor()
		if stale >= rulesStaleWarnAfter {
			slog.Error("policy_snapshot_stale",
				"component", "kvisior/kafka",
				"stale_for", stale.Truncate(time.Second).String(),
				"syscall_rules", c.lastSyscallRules.Load(),
				"error", err,
				"impact", "disabled_or_deleted_policies_still_enforced")
			return false
		}
		slog.Warn("rules_load_failed",
			"component", "kvisior/kafka",
			"error", err)
		return false
	}

	c.matcher.Replace(syscallRules)
	c.lastRulesOK.Store(time.Now().UnixNano())
	firstLoad := !c.rulesLoaded.Swap(true)
	prevSyscall := c.lastSyscallRules.Swap(int64(len(syscallRules)))
	changed := prevSyscall != int64(len(syscallRules))
	if firstLoad || changed || c.debugLogs {
		slog.Info("rules_refreshed",
			"component", "kvisior/kafka",
			"syscall_rules", len(syscallRules),
			"changed", changed)
	}
	return true
}

func sourceTime(ev map[string]any) time.Time {
	return runtimepolicy.EventTime(ev, time.Time{})
}
