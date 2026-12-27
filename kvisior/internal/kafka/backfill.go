package kafka

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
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

type watchReplay struct {
	mgr                       *podwatch.Manager
	watches                   map[string]podwatch.WatchSnapshot
	before                    time.Time
	gaps                      map[string]time.Time
	scanned, decoded, matched int64
}

// Use an independent reader and a fixed end for every partition. Work backwards
// in time slices so an interrupted replay still covers the newest calls first.
func WarmWatchRing(ctx context.Context, brokers []string, topic string, mgr *podwatch.Manager, extra ...kgo.Opt) {
	at := time.Now()
	watches := mgr.Watches()
	if len(watches) == 0 {
		return
	}
	earliest := at
	for _, w := range watches {
		if w.Since.Before(earliest) {
			earliest = w.Since
		}
	}
	if cutoff := at.Add(-24 * time.Hour); earliest.Before(cutoff) {
		earliest = cutoff
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	r := watchReplay{mgr: mgr, watches: watches, before: at, gaps: make(map[string]time.Time)}
	mgr.SetReplayCoverage(true, at, nil)
	err := r.run(ctx, brokers, topic, earliest, extra...)
	mgr.SetReplayCoverage(false, r.before, r.gaps)
	log := slog.With("topic", topic, "scanned", r.scanned, "decoded", r.decoded, "matched", r.matched, "elapsed", time.Since(at))
	if err != nil || len(r.gaps) > 0 {
		log.Warn("watch_replay_incomplete", "error", err, "before", r.before, "gaps", len(r.gaps))
	} else {
		log.Info("watch_replay_complete")
	}
}

func (r *watchReplay) gap(key string, at time.Time) {
	if at.After(r.gaps[key]) {
		r.gaps[key] = at
	}
}

// The bridge keys frames by namespace/pod. Skip other pods without inflating
// them. Legacy records without a pod key still need payload inspection.
func (r *watchReplay) visit(record *kgo.Record) error {
	r.scanned++
	key := string(record.Key)
	if !strings.Contains(key, "/") {
		key = ""
	}
	if key != "" {
		if _, ok := r.watches[key]; !ok {
			return nil
		}
	}
	return runtimewire.Visit(record, func(rec *kgo.Record) error {
		r.decoded++
		var ev map[string]any
		if json.Unmarshal(rec.Value, &ev) != nil {
			at := rec.Timestamp
			if at.IsZero() || at.After(r.before) {
				at = r.before
			}
			r.gap(key, at)
			return nil
		}
		ns, pod, sc := stringField(ev, "namespace"), stringField(ev, "pod"), stringField(ev, "syscall")
		kind := eventKindFromMap(ev, sc)
		snapshot, ok := r.watches[ns+"/"+pod]
		if !ok || !podwatch.Matches(snapshot.PodWatchSelection, kind, sc) {
			return nil
		}
		ts := runtimepolicy.EventTime(ev, rec.Timestamp)
		if ts.Before(snapshot.Since) {
			return nil
		}
		uid := stringField(ev, "pod_uid")
		if uid == "" {
			uid = stringField(ev, "podUID")
		}
		// Add rechecks current selections, per-hook timestamps and clear boundaries.
		r.mgr.Add(ns, pod, uid, kind, sc, json.RawMessage(rec.Value), ts)
		r.matched++
		return nil
	})
}

func (r *watchReplay) run(ctx context.Context, brokers []string, topic string, earliest time.Time, extra ...kgo.Opt) error {
	opts := append(FetchLimits(), kgo.SeedBrokers(brokers...), kgo.FetchMaxWait(time.Second), kgo.ConsumeResetOffset(kgo.NoResetOffset()))
	cl, err := kgo.NewClient(append(opts, extra...)...)
	if err != nil {
		return err
	}
	defer cl.Close()
	admin := kadm.NewClient(cl)
	end, err := admin.ListEndOffsets(ctx, topic)
	if err != nil {
		return err
	}
	if err = end.Error(); err != nil {
		return err
	}
	floor, err := admin.ListStartOffsets(ctx, topic)
	if err != nil {
		return err
	}
	if err = floor.Error(); err != nil {
		return err
	}
	high := map[int32]int64{}
	for p, h := range end[topic] {
		high[p] = h.Offset
	}
	if len(high) == 0 {
		return fmt.Errorf("empty partition metadata for %s", topic)
	}
	// Honour an explicit operator cap. By default the 24h horizon, deadline,
	// bounded fetches and the ring's per-key and global byte caps bound work.
	limit := int64(env.Int("KVISIOR_WATCH_REPLAY_RECORDS", 0))
	for r.before.After(earliest) {
		start := r.before.Add(-15 * time.Minute)
		if start.Before(earliest) {
			start = earliest
		}
		lows, err := admin.ListOffsetsAfterMilli(ctx, start.UnixMilli(), topic)
		if err != nil {
			return err
		}
		if err = lows.Error(); err != nil {
			return err
		}
		low := make(map[int32]int64, len(high))
		capped := false
		for p, hi := range high {
			l, ok := lows.Lookup(topic, p)
			f, exists := floor.Lookup(topic, p)
			if !ok || !exists || l.Offset < 0 || f.Offset < 0 {
				return fmt.Errorf("missing watch replay offset for partition %d", p)
			}
			first := min(l.Offset, hi)
			if first == f.Offset && f.Offset > 0 && l.Timestamp > start.UnixMilli() {
				r.gap("", time.UnixMilli(l.Timestamp))
			}
			if limit > 0 && end[topic][p].Offset-first > limit {
				first = end[topic][p].Offset - limit
				capped = true
			}
			low[p] = first
		}
		if err = r.readRange(ctx, cl, topic, low, high); err != nil {
			return err
		}
		if capped {
			return fmt.Errorf("watch replay record limit reached")
		}
		high = low
		r.before = start
		r.mgr.SetReplayCoverage(true, start, r.gaps)
	}
	r.before = time.Time{}
	return nil
}

func (r *watchReplay) readRange(ctx context.Context, cl *kgo.Client, topic string, low, high map[int32]int64) error {
	offsets := map[int32]kgo.Offset{}
	pending := map[int32]int64{}
	for p, hi := range high {
		if low[p] < hi {
			offsets[p] = kgo.NewOffset().At(low[p])
			pending[p] = hi
		}
	}
	if len(pending) == 0 {
		return nil
	}
	cl.AddConsumePartitions(map[string]map[int32]kgo.Offset{topic: offsets})
	for len(pending) > 0 {
		fs := cl.PollRecords(ctx, 256)
		if err := ctx.Err(); err != nil {
			return err
		}
		if errs := fs.Errors(); len(errs) > 0 {
			return errs[0].Err
		}
		var done []int32
		for _, record := range fs.Records() {
			p := record.Partition
			hi, ok := pending[p]
			if !ok || record.Offset < low[p] {
				continue
			}
			if record.Offset >= hi-1 {
				delete(pending, p)
				done = append(done, p)
			}
			if record.Offset < hi {
				if err := r.visit(record); err != nil {
					return err
				}
			}
		}
		if len(done) > 0 {
			cl.RemoveConsumePartitions(map[string][]int32{topic: done})
		}
	}
	return nil
}
