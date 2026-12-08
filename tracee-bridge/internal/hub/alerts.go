package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"log/slog"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func (h *Hub) runAlerts(ctx context.Context, cl *kgo.Client) {
	for !h.alerter.Ready() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	consumeAlerts(ctx, cl, func(ctx context.Context, r *kgo.Record) error {
		// Accept both historic numeric IDs and standalone string IDs.
		var doc struct {
			mapper.UIEvent
			LegacyID json.RawMessage `json:"id"`
		}
		err := json.Unmarshal(r.Value, &doc)
		source := doc.EventID
		if source == "" {
			source = fmt.Sprintf("%s/%d/%s", r.Topic, r.Partition, runtimewire.OffsetID(r))
		}
		if err == nil && doc.Syscall != "" {
			return h.alerter.Evaluate(ctx, &doc.UIEvent, source)
		}
		// Keep the original in its source topic; emit only its location and size.
		notice, _ := json.Marshal(map[string]any{"reason": "invalid_alert_input", "topic": r.Topic, "partition": r.Partition, "offset": r.Offset, "bytes": len(r.Value)})
		return cl.ProduceSync(ctx, &kgo.Record{Topic: r.Topic + "-quarantine", Key: []byte(source), Value: notice}).FirstErr()
	})
}

func consumeAlerts(ctx context.Context, cl *kgo.Client, handle func(context.Context, *kgo.Record) error) {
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
