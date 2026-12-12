package kafka

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/agentwire"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
)

const agentGroup = "wolfee-hub-agent-v1"
const agentAttempt = 20 * time.Second

type agentDelivery struct {
	progress                                                    runtimeProgress
	fetchErrors, commitErrors, commits, retries                 atomic.Int64
	unauthenticated, quarantined, quarantineFailures, delivered atomic.Int64
	committedAt                                                 atomic.Int64
}

func (c *Consumer) AgentHealth() (configured, ready bool, stats map[string]any) {
	if c == nil || c.agent == nil {
		return false, false, nil
	}
	ok, stats := c.agent.health()
	return true, ok, stats
}

func (s *agentDelivery) health() (bool, map[string]any) {
	p := &s.progress
	var since int64
	if start := p.pending.Load(); start > 0 {
		since = max(0, int64(time.Since(time.Unix(0, start))/time.Second))
	}
	var last string
	if n := s.committedAt.Load(); n > 0 {
		last = time.Unix(0, n).UTC().Format(time.RFC3339Nano)
	}
	return p.ready(time.Now()), map[string]any{
		"running": p.running.Load(), "assigned": p.partitions.Load(), "pending_seconds": since,
		"fetch_errors": s.fetchErrors.Load(), "commit_errors": s.commitErrors.Load(), "retries": s.retries.Load(),
		"quarantined": s.quarantined.Load(), "quarantine_failures": s.quarantineFailures.Load(),
		"unauthenticated": s.unauthenticated.Load(), "delivered": s.delivered.Load(),
		"commits": s.commits.Load(), "last_commit_at": last,
	}
}

func (s *agentDelivery) heartbeat(ctx context.Context, cluster string) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			ready, stats := s.health()
			slog.Info("agent_consumer_stats", "cluster", cluster, "group", agentGroup, "ready", ready, "delivery", stats)
		}
	}
}

func newAgentConsumer(seeds []string, topic string, dial kgo.Opt, s *agentDelivery) (*kgo.Client, error) {
	const size = agentwire.BatchBytes + 65536
	p := &s.progress
	return kgo.NewClient(kgo.SeedBrokers(seeds...), dial, kgo.ConsumerGroup(agentGroup), kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()), kgo.DisableAutoCommit(), kgo.BlockRebalanceOnPoll(),
		kgo.FetchMaxPartitionBytes(size), kgo.FetchMaxBytes(size), kgo.BrokerMaxReadBytes(size+65536),
		kgo.ProducerBatchMaxBytes(agentwire.BatchBytes), kgo.BrokerMaxWriteBytes(size), kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.AllowAutoTopicCreation(), kgo.RecordDeliveryTimeout(agentAttempt), kgo.WithHooks(p),
		kgo.OnPartitionsAssigned(func(_ context.Context, _ *kgo.Client, parts map[string][]int32) {
			p.partitions.Add(int64(len(parts[topic])))
		}),
		kgo.OnPartitionsRevoked(func(_ context.Context, _ *kgo.Client, parts map[string][]int32) {
			p.partitions.Add(-int64(len(parts[topic])))
		}),
		kgo.OnPartitionsLost(func(context.Context, *kgo.Client, map[string][]int32) { p.partitions.Store(0) }),
	)
}

type agentReceiver struct {
	cluster       string
	key, auditKey []byte
	routes        http.Handler
	stats         *agentDelivery
	produce       func(context.Context, *kgo.Record, func(*kgo.Record, error))
	commit        func(context.Context, ...*kgo.Record) error
}

func consumeAgents(ctx context.Context, c *kgo.Client, cluster string, key, auditKey []byte, routes http.Handler, s *agentDelivery) {
	ctx, cancel := context.WithCancel(ctx)
	defer c.CloseAllowingRebalance()
	defer cancel()
	p := &s.progress
	p.running.Store(true)
	defer p.running.Store(false)
	go s.heartbeat(ctx, cluster)
	receiver := agentReceiver{cluster: cluster, key: key, auditKey: auditKey, routes: routes, stats: s, produce: c.Produce, commit: c.CommitRecords}
	for ctx.Err() == nil {
		// PollRecords otherwise waits indefinitely for the next nonempty fetch.
		// After a single error, healthy idle partitions must be able to recover.
		var batch kgo.Fetches
		if p.failedFetch.Load() != 0 || p.failedCommit.Load() != 0 {
			poll, stop := context.WithTimeout(ctx, 10*time.Second)
			batch = c.PollRecords(poll, 1)
			idle := batch.Empty() && errors.Is(batch.Err(), context.DeadlineExceeded) && errors.Is(poll.Err(), context.DeadlineExceeded)
			stop()
			if idle {
				p.recoverAgentIdle(time.Now())
				c.AllowRebalance()
				continue
			}
		} else {
			batch = c.PollRecords(ctx, 1)
		}
		if ctx.Err() != nil || batch.IsClientClosed() {
			return
		}
		errs := batch.Errors()
		if len(errs) == 0 {
			p.failedFetch.Store(0)
		} else {
			p.failedFetch.CompareAndSwap(0, time.Now().UnixNano())
		}
		for _, e := range errs {
			s.fetchErrors.Add(1)
			slog.Warn("agent_fetch_failed", "cluster", cluster, "partition", e.Partition, "error", e.Err)
		}
		var err error
		for _, r := range batch.Records() {
			err = receiver.consume(ctx, r)
			if err != nil {
				break
			}
		}
		// Errors from an expired group generation cannot be fixed by retrying
		// CommitRecords while BlockRebalanceOnPoll prevents the group from rejoining.
		c.AllowRebalance()
		if err != nil && !agentGenerationLost(err) {
			return
		}
		if len(errs) > 0 && batch.Empty() && !agentRetry(ctx) {
			return
		}
	}
}

// A quiet poll only counts as recovery when the broker has actually replied.
func (p *runtimeProgress) recoverAgentIdle(now time.Time) {
	if p.partitions.Load() > 0 && p.lastFetch.Load() > now.Add(-10*time.Second).UnixNano() {
		p.failedFetch.Store(0)
		p.failedCommit.Store(0)
	}
}

func agentGenerationLost(err error) bool {
	return errors.Is(err, kerr.IllegalGeneration) || errors.Is(err, kerr.RebalanceInProgress) || errors.Is(err, kerr.UnknownMemberID) ||
		errors.Is(err, kerr.FencedInstanceID) || errors.Is(err, kerr.FencedMemberEpoch) || errors.Is(err, kerr.StaleMemberEpoch)
}

func (a *agentReceiver) consume(ctx context.Context, r *kgo.Record) error {
	p := &a.stats.progress
	p.pending.Store(time.Now().UnixNano())
	defer p.pending.Store(0)
	var err error
	if !agentwire.Verified(a.key, a.cluster, r) && !agentwire.VerifiedAudit(a.auditKey, a.cluster, r) {
		a.stats.unauthenticated.Add(1)
		err = a.quarantine(ctx, r, r.Value, -1, "unverified")
	} else if !json.Valid(r.Value) {
		// A partial HTTP read can be retried, but incomplete JSON already
		// stored in Kafka will never change on the next delivery.
		err = a.quarantine(ctx, r, r.Value, -1, "invalid_json")
	} else {
		err = a.deliver(ctx, r, r.Value, -1)
	}
	if err != nil {
		return err
	}
	p.pending.Store(time.Now().UnixNano())
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, agentAttempt)
		err := a.commit(attempt, r)
		cancel()
		if err == nil {
			p.failedCommit.Store(0)
			a.stats.committedAt.Store(time.Now().UnixNano())
			a.stats.commits.Add(1)
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		a.stats.commitErrors.Add(1)
		p.failedCommit.CompareAndSwap(0, time.Now().UnixNano())
		rejoin := agentGenerationLost(err)
		slog.Warn("agent_commit_failed", "cluster", a.cluster, "topic", r.Topic, "partition", r.Partition, "offset", r.Offset, "rejoin", rejoin, "error", err)
		if rejoin || errors.Is(err, kgo.ErrClientClosed) {
			return err
		}
		a.stats.retries.Add(1)
		if !agentRetry(ctx) {
			return ctx.Err()
		}
	}
	return ctx.Err()
}

// Isolate a rejected member only for envelopes whose members have independent
// identity. Never split an unauthenticated record or an arbitrary request.
func agentMembers(path string, body []byte) (string, []json.RawMessage) {
	var field string
	switch path {
	case "/internal/push/audit":
		field = "events"
	case agentwire.AuditLogPath:
		field = "records"
	case "/internal/alert-log":
		field = "alerts"
	default:
		return "", nil
	}
	var wrapper map[string]json.RawMessage
	var rows []json.RawMessage
	if json.Unmarshal(body, &wrapper) != nil || json.Unmarshal(wrapper[field], &rows) != nil || len(rows) < 2 {
		return "", nil
	}
	return field, rows
}

func (a *agentReceiver) deliver(ctx context.Context, r *kgo.Record, body []byte, member int) error {
	path := string(r.Key)
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(clusterctx.WithAuthenticatedAgent(ctx, a.cluster), agentAttempt)
		req, err := http.NewRequestWithContext(attempt, http.MethodPost, path, bytes.NewReader(body))
		if err != nil {
			cancel()
			return a.quarantine(ctx, r, body, member, "invalid_path")
		}
		req.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		a.routes.ServeHTTP(out, req)
		cancelled := attempt.Err() != nil
		cancel()
		code := out.Code
		switch {
		case !cancelled && code >= 200 && code < 300:
			a.stats.delivered.Add(1)
			return nil
		case !cancelled && code >= 400 && code < 500 && code != http.StatusTooManyRequests && code != http.StatusRequestTimeout && code != http.StatusTooEarly:
			if member < 0 {
				if field, rows := agentMembers(path, body); len(rows) > 1 {
					// Rebuild one envelope at a time, retaining the exact member bytes.
					// A failed sibling cannot acknowledge the parent offset.
					prefix := []byte(`{"` + field + `":[`)
					for i, row := range rows {
						a.stats.progress.pending.Store(time.Now().UnixNano())
						part := make([]byte, 0, len(prefix)+len(row)+2)
						part = append(part, prefix...)
						part = append(part, row...)
						part = append(part, ']', '}')
						if err := a.deliver(ctx, r, part, i); err != nil {
							return err
						}
					}
					return nil
				}
			}
			return a.quarantine(ctx, r, body, member, fmt.Sprintf("http_%d", code))
		default:
			a.stats.retries.Add(1)
			slog.Warn("agent_delivery_retry", "cluster", a.cluster, "partition", r.Partition, "offset", r.Offset, "member", member, "status", code)
			if !agentRetry(ctx) {
				return ctx.Err()
			}
		}
	}
	return ctx.Err()
}

func (a *agentReceiver) quarantine(ctx context.Context, r *kgo.Record, body []byte, member int, reason string) error {
	id := strconv.FormatInt(r.Offset, 10)
	if member >= 0 {
		id += "." + strconv.Itoa(member)
	}
	record := func() *kgo.Record {
		return &kgo.Record{
			Topic: r.Topic + "-quarantine", Key: r.Key, Value: body,
			Headers: []kgo.RecordHeader{
				{Key: "reason", Value: []byte(reason)}, {Key: "source", Value: []byte(agentGroup)},
				{Key: "cluster", Value: []byte(a.cluster)}, {Key: "source_topic", Value: []byte(r.Topic)},
				{Key: "source_partition", Value: []byte(strconv.Itoa(int(r.Partition)))},
				{Key: "source_offset", Value: []byte(strconv.FormatInt(r.Offset, 10))},
				{Key: "source_member", Value: []byte(id)},
			},
		}
	}
	// Waiting for an idempotent produce can exceed its context deadline when
	// a response is lost. Wait for the same callback until acknowledged or
	// cancelled instead of issuing a second publish on every timed-out wait.
	for ctx.Err() == nil {
		done := make(chan error, 1)
		a.produce(ctx, record(), func(_ *kgo.Record, err error) { done <- err })
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			if err == nil {
				a.stats.quarantined.Add(1)
				slog.Warn("agent_quarantined", "cluster", a.cluster, "topic", r.Topic, "partition", r.Partition, "member", id, "reason", reason)
				return nil
			}
			a.stats.quarantineFailures.Add(1)
			a.stats.retries.Add(1)
			slog.Warn("agent_quarantine_failed", "cluster", a.cluster, "topic", r.Topic, "partition", r.Partition, "member", id, "reason", reason, "error", err)
			if errors.Is(err, kgo.ErrClientClosed) {
				return err
			}
			if !agentRetry(ctx) {
				return ctx.Err()
			}
		}
	}
	return ctx.Err()
}

func agentRetry(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(2 * time.Second):
		return true
	}
}
