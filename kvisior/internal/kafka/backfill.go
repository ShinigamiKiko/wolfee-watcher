package kafka

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/events"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/pkg/alerts/runtimepolicy"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"github.com/wolfee-watcher/pkg/env"
)

func eventKindFromMap(ev map[string]any, sc string) events.Kind {
	if raw, ok := ev["event_kind"].(string); ok && raw != "" {
		return events.Kind(raw)
	}
	return events.KindFor(sc)
}

// Replay uses independent partition assignments, never the main consumer's
// group or offsets. A finite end offset per partition keeps live traffic from
// prolonging startup or stopping the replay at the first busy partition.
func WarmWatchRing(ctx context.Context, brokers []string, topic string, mgr *podwatch.Manager, extra ...kgo.Opt) {
	watches := mgr.Watches()
	if len(watches) == 0 {
		return
	}
	earliest := time.Now()
	for _, watch := range watches {
		if watch.Since.Before(earliest) {
			earliest = watch.Since
		}
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	if earliest.Before(cutoff) {
		earliest = cutoff
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	mgr.SetReplayStatus(true, false)
	partial, err := replay(ctx, brokers, topic, mgr, earliest, extra...)
	mgr.SetReplayStatus(false, partial || err != nil)
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Warn("watch_replay_incomplete", "topic", topic, "error", err)
	}
}

func replay(ctx context.Context, brokers []string, topic string, mgr *podwatch.Manager, earliest time.Time, extra ...kgo.Opt) (bool, error) {
	opts := append(FetchLimits(), kgo.SeedBrokers(brokers...), kgo.FetchMaxWait(time.Second))
	cl, err := kgo.NewClient(append(opts, extra...)...)
	if err != nil {
		return true, err
	}
	defer cl.Close()
	admin := kadm.NewClient(cl)
	start, err := admin.ListOffsetsAfterMilli(ctx, earliest.UnixMilli(), topic)
	if err != nil {
		return true, err
	}
	if err = start.Error(); err != nil {
		return true, err
	}
	end, err := admin.ListEndOffsets(ctx, topic)
	if err != nil {
		return true, err
	}
	if err = end.Error(); err != nil {
		return true, err
	}
	offsets := map[int32]kgo.Offset{}
	pending := map[int32]int64{}
	limit := int64(min(50000, max(1, env.Int("KVISIOR_WATCH_REPLAY_RECORDS", 5000))))
	partial := false
	for partition, high := range end[topic] {
		low, ok := start.Lookup(topic, partition)
		if !ok || low.Offset < 0 {
			return true, fmt.Errorf("missing watch replay offset for partition %d", partition)
		}
		if low.Offset >= high.Offset {
			continue
		}
		first := max(low.Offset, high.Offset-limit)
		partial = partial || first > low.Offset
		offsets[partition] = kgo.NewOffset().At(first)
		pending[partition] = high.Offset
	}
	if len(pending) == 0 {
		return partial, nil
	}
	cl.AddConsumePartitions(map[string]map[int32]kgo.Offset{topic: offsets})
	budget := 32 << 20
	for len(pending) > 0 {
		fs := cl.PollRecords(ctx, 256)
		if err := ctx.Err(); err != nil {
			return true, err
		}
		if errs := fs.Errors(); len(errs) > 0 {
			return true, errs[0].Err
		}
		for _, record := range fs.Records() {
			high, ok := pending[record.Partition]
			if !ok {
				continue
			}
			if record.Offset >= high-1 {
				delete(pending, record.Partition)
				cl.PauseFetchPartitions(map[string][]int32{topic: {record.Partition}})
			}
			if record.Offset >= high {
				continue
			}
			budget -= runtimewire.ExpandedSize(record.Value)
			if budget < 0 {
				return true, fmt.Errorf("watch replay byte limit reached")
			}
			err := runtimewire.Visit(record, func(rec *kgo.Record) error {
				var ev map[string]any
				if json.Unmarshal(rec.Value, &ev) != nil {
					partial = true
					return nil
				}
				ns, pod, sc := stringField(ev, "namespace"), stringField(ev, "pod"), stringField(ev, "syscall")
				kind := eventKindFromMap(ev, sc)
				if !mgr.ShouldCapture(ns, pod, kind, sc) {
					return nil
				}
				uid := stringField(ev, "pod_uid")
				if uid == "" {
					uid = stringField(ev, "podUID")
				}
				ts := runtimepolicy.EventTime(ev, rec.Timestamp)
				mgr.Add(ns, pod, uid, kind, sc, json.RawMessage(rec.Value), ts)
				return nil
			})
			if err != nil {
				return true, err
			}
		}
	}
	return partial, nil
}
