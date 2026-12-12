package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

// Alerts have their own offset so live subscribers cannot skip alert rules.
func (h *Hub) runAlerts(brokers []string, topic string) {
	client, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...), kgo.ConsumeTopics(topic),
		kgo.FetchMaxBytes(4<<20), kgo.MaxConcurrentFetches(1),
		kgo.ConsumerGroup("tracee-bridge-alerts"), kgo.DisableAutoCommit(),
		kgo.BlockRebalanceOnPoll(), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
	)
	if err != nil {
		slog.Error("alert_consumer_init_failed", "error", err)
		return
	}
	defer client.Close()
	for h.ctx.Err() == nil && !h.alerter.Ready() {
		select {
		case <-h.ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	consumeAlerts(h.ctx, client, h.alerter.WaitForRules, func(ctx context.Context, record *kgo.Record) error {
		if h.alerter.RuleCount() == 0 {
			return nil
		}
		event, err := decodeAlertEvent(record.Value)
		if err == nil && event.Syscall != "" {
			return h.alerter.Evaluate(event)
		}
		notice, _ := json.Marshal(map[string]any{"reason": "invalid_alert_input", "topic": record.Topic, "partition": record.Partition, "offset": record.Offset, "bytes": len(record.Value)})
		q := &kgo.Record{Topic: topic + "-quarantine", Key: []byte(fmt.Sprintf("alerts:%s:%d:%s", record.Topic, record.Partition, runtimewire.OffsetID(record))), Value: notice}
		return client.ProduceSync(ctx, q).FirstErr()
	})
}

func consumeAlerts(ctx context.Context, cl *kgo.Client, waitForRules func(context.Context, time.Time) error, handle func(context.Context, *kgo.Record) error) {
	// The client uses BlockRebalanceOnPoll. Finish commits and rewinds for this
	// assignment before allowing a new owner to take any of these partitions.
	defer cl.AllowRebalance()
	type partition struct {
		topic string
		id    int32
	}
	paused := make(map[partition]time.Time)
	for ctx.Err() == nil {
		var next time.Time
		for p, until := range paused {
			if time.Until(until) <= 0 {
				cl.ResumeFetchPartitions(map[string][]int32{p.topic: {p.id}})
				delete(paused, p)
			} else if next.IsZero() || until.Before(next) {
				next = until
			}
		}
		pollCtx := ctx
		var fetched kgo.Fetches
		if next.IsZero() {
			fetched = cl.PollRecords(pollCtx, 256)
		} else {
			var cancel context.CancelFunc
			pollCtx, cancel = context.WithDeadline(ctx, next)
			fetched = cl.PollRecords(pollCtx, 256)
			cancel()
		}
		if ctx.Err() != nil {
			return
		}
		for _, e := range fetched.Errors() {
			if !errors.Is(e.Err, context.DeadlineExceeded) {
				slog.Warn("alert_fetch_failed", "partition", e.Partition, "error", e.Err)
			}
		}
		if waitForRules != nil && !fetched.Empty() {
			var newest time.Time
			fetched.EachRecord(func(r *kgo.Record) {
				if r.Timestamp.After(newest) {
					newest = r.Timestamp
				}
			})
			if err := waitForRules(ctx, newest); err != nil {
				return
			}
		}
		var completed, failed []*kgo.Record
		fetched.EachPartition(func(p kgo.FetchTopicPartition) {
			var last *kgo.Record
			for _, r := range p.Records {
				err := runtimewire.Visit(r, func(child *kgo.Record) error {
					wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
					defer cancel()
					return handle(wctx, child)
				})
				if err != nil {
					slog.Error("alert_write_retry", "topic", r.Topic, "partition", r.Partition, "offset", r.Offset, "error", err)
					failed = append(failed, r)
					break
				}
				last = r
			}
			if last != nil {
				completed = append(completed, last)
			}
		})
		if len(completed) > 0 {
			if err := cl.CommitRecords(ctx, completed...); err != nil && ctx.Err() == nil {
				slog.Warn("alert_commit_failed", "error", err)
			}
		}
		for _, r := range failed {
			cl.PauseFetchPartitions(map[string][]int32{r.Topic: {r.Partition}})
			cl.SetOffsets(map[string]map[int32]kgo.EpochOffset{r.Topic: {r.Partition: {Epoch: r.LeaderEpoch, Offset: r.Offset}}})
			paused[partition{r.Topic, r.Partition}] = time.Now().Add(time.Second)
		}
		cl.AllowRebalance()
	}
}

// Earlier producers stored a numeric ID. Preserve it as text for matching
// without converting it through float64 or dropping historical events.
func decodeAlertEvent(raw []byte) (*mapper.UIEvent, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, fmt.Errorf("event must be a JSON object")
	}
	if id := bytes.TrimSpace(fields["id"]); len(id) > 0 && id[0] != '"' {
		if bytes.Equal(id, []byte("null")) {
			fields["id"] = json.RawMessage(`""`)
		} else {
			var n json.Number
			if err := json.Unmarshal(id, &n); err != nil {
				return nil, fmt.Errorf("invalid legacy event id: %w", err)
			}
			encoded, err := json.Marshal(n.String())
			if err != nil {
				return nil, err
			}
			fields["id"] = encoded
		}
		encoded, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		raw = encoded
	}
	var event mapper.UIEvent
	if err := json.Unmarshal(raw, &event); err != nil {
		return nil, err
	}
	return &event, nil
}
