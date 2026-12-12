package consumer

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/wolfee-watcher/anomaly-detector/internal/recon"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

// Recovery is a bounded read of already committed records. It never joins
// anomaly-v1, rewinds that group's offsets, trains baselines, or emits events.
const (
	recoveryOffsets = 8192
	recoveryTimeout = 12 * time.Second
	// Include the network window plus its suppression interval.
	recoveryWindow  = 3 * recon.ScanWindow
	recoveryEntries = 16384
)

type contextRecovery struct {
	clientOptions []kgo.Opt
	mu            sync.Mutex
	pending       map[int32]bool
}

func (s *contextRecovery) assign(partitions []int32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = make(map[int32]bool)
	}
	for _, p := range partitions {
		s.pending[p] = true
	}
}

// Wait for the first live offset rather than comparing against wall time.
// After a long outage this boundary can itself be hours in the past.
func (s *contextRecovery) begin(fs kgo.Fetches) map[int32]*historyPrefix {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) == 0 {
		return nil
	}
	wanted := make(map[int32]*historyPrefix)
	for it := fs.RecordIter(); !it.Done(); {
		r := it.Next()
		if !s.pending[r.Partition] {
			continue
		}
		delete(s.pending, r.Partition)
		if r.Offset <= 0 {
			continue
		}
		var first time.Time
		_ = runtimewire.Visit(r, func(rec *kgo.Record) error {
			var ev map[string]any
			if json.Unmarshal(rec.Value, &ev) == nil {
				at := sourceTime(ev, rec.Timestamp)
				if first.IsZero() || at.Before(first) {
					first = at
				}
			}
			return nil
		})
		if first.IsZero() {
			first = r.Timestamp
		}
		wanted[r.Partition] = &historyPrefix{topic: r.Topic, end: r.Offset, cutoff: first.Add(-recoveryWindow)}
	}
	return wanted
}

type historyPrefix struct {
	topic   string
	end     int64
	cutoff  time.Time
	entries []observation
	evicted int
	// True when the reader reached either offset zero or the time boundary.
	coversWindow bool
}

// Keep just the short-lived keys. Stage them until this partition reaches its
// boundary: a partial read could contain the first half of a consumed pair.
type observation struct {
	at               time.Time
	key, pid         string
	ns, workload, ip string
	port             uint32
}

func (p *historyPrefix) collect(ctx context.Context, c *Consumer, r *kgo.Record) error {
	if r.Offset == 0 {
		p.coversWindow = true
	}
	return runtimewire.Visit(r, func(rec *kgo.Record) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var ev map[string]any
		if !utf8.Valid(rec.Value) || json.Unmarshal(rec.Value, &ev) != nil {
			return nil
		}
		if sourceTime(ev, rec.Timestamp).Before(p.cutoff) {
			p.coversWindow = true
			return nil
		}
		sc := strVal(ev, "syscall")
		switch sc {
		case "memfd_create", "execve", "execveat", "sched_process_exec", "connect", "sendto":
		default:
			return nil
		}
		base, _ := c.eventIdentity(ctx, ev, rec.Timestamp)
		if base == nil {
			return nil
		}
		entry := observation{at: base.Ts}
		if sc == "connect" || sc == "sendto" {
			entry.ip, entry.port = endpoint(ev)
			if entry.ip == "" || entry.port == 0 {
				return nil
			}
			entry.ns, entry.workload = base.SrcNamespace, base.SrcDeployment
		} else {
			entry.key = memfdKey(base)
			if entry.key == "" {
				return nil
			}
			if sc == "memfd_create" {
				entry.pid = base.SrcPID
			}
		}
		if len(p.entries) < recoveryEntries {
			p.entries = append(p.entries, entry)
		} else {
			p.entries[p.evicted%recoveryEntries] = entry
			p.evicted++
		}
		return nil
	})
}

func (p *historyPrefix) apply(c *Consumer) {
	for i := range p.entries {
		o := p.entries[(p.evicted+i)%len(p.entries)]
		switch {
		case o.port != 0:
			c.recon.Observe(o.ns, o.workload, o.ip, o.port, o.at)
		case o.pid != "":
			c.recordMemfdAt(o.key, o.pid, o.at)
		default:
			c.consumeMemfdAt(o.key, o.at)
		}
	}
}

// A partition may contain only a few frames per minute, or thousands.
// Seek by the first unprocessed event's clock, not the current wall clock.
// Read some overlap and one predecessor to prove coverage of sparse keys.
// Keep a hard offset bound even when the time lookup fails or clocks drift.
func historyOffsets(ctx context.Context, reader kmsg.Requestor, wanted map[int32]*historyPrefix) map[string]map[int32]kgo.Offset {
	req := kmsg.NewPtrListOffsetsRequest()
	topics := make(map[string]int)
	offsets := make(map[string]map[int32]kgo.Offset)
	for partition, p := range wanted {
		if offsets[p.topic] == nil {
			offsets[p.topic] = make(map[int32]kgo.Offset)
			topics[p.topic] = len(req.Topics)
			req.Topics = append(req.Topics, kmsg.ListOffsetsRequestTopic{Topic: p.topic})
		}
		offsets[p.topic][partition] = kgo.NewOffset().At(max(0, p.end-recoveryOffsets))
		topic := &req.Topics[topics[p.topic]]
		part := kmsg.NewListOffsetsRequestTopicPartition()
		part.Partition = partition
		part.Timestamp = max(0, p.cutoff.Add(-10*time.Second).UnixMilli())
		topic.Partitions = append(topic.Partitions, part)
	}
	lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	resp, err := req.RequestWith(lookup, reader)
	if err != nil || resp == nil {
		return offsets
	}
	for _, topic := range resp.Topics {
		for _, part := range topic.Partitions {
			p := wanted[part.Partition]
			if p == nil || p.topic != topic.Topic || part.ErrorCode != 0 || part.Offset < 0 || part.Offset > p.end {
				continue
			}
			start := max(0, p.end-recoveryOffsets, part.Offset-1)
			offsets[topic.Topic][part.Partition] = kgo.NewOffset().At(start)
		}
	}
	return offsets
}

func (c *Consumer) restoreContext(ctx context.Context, fs kgo.Fetches) {
	wanted := c.recovery.begin(fs)
	if len(wanted) == 0 {
		return
	}
	attempt, cancel := context.WithTimeout(ctx, recoveryTimeout)
	defer cancel()
	opts := append([]kgo.Opt{
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.FetchMaxBytes(4 << 20), kgo.MaxConcurrentFetches(1), kgo.FetchMaxWait(200 * time.Millisecond),
	}, c.recovery.clientOptions...)
	reader, err := kgo.NewClient(opts...)
	if err == nil {
		defer reader.Close()
		reader.AddConsumePartitions(historyOffsets(attempt, reader, wanted))
		err = c.readHistory(attempt, wanted, reader.PollRecords, func(topic string, p int32) { reader.PauseFetchPartitions(map[string][]int32{topic: {p}}) })
	}
	if err != nil && ctx.Err() == nil {
		c.delivery.recoveryIncomplete.Add(int64(len(wanted)))
		slog.Warn("anomaly_context_incomplete", "cluster", c.cluster, "partitions", len(wanted), "error", err)
	}
}

func (c *Consumer) readHistory(ctx context.Context, wanted map[int32]*historyPrefix, poll func(context.Context, int) kgo.Fetches, pause func(string, int32)) error {
	for len(wanted) > 0 {
		fs := poll(ctx, 128)
		if err := ctx.Err(); err != nil {
			return err
		}
		if fs.IsClientClosed() {
			return kgo.ErrClientClosed
		}
		if errs := fs.Errors(); len(errs) > 0 {
			return errs[0].Err
		}
		for it := fs.RecordIter(); !it.Done(); {
			r := it.Next()
			p := wanted[r.Partition]
			if p == nil || p.topic != r.Topic {
				continue
			}
			if r.Offset < p.end {
				if err := p.collect(ctx, c, r); err != nil {
					return err
				}
			}
			if r.Offset >= p.end-1 {
				if err := ctx.Err(); err != nil {
					return err
				}
				p.apply(c)
				if p.evicted > 0 || !p.coversWindow {
					c.delivery.recoveryIncomplete.Add(1)
					slog.Warn("anomaly_context_truncated", "cluster", c.cluster, "partition", r.Partition, "discarded", p.evicted, "covers_window", p.coversWindow)
				} else {
					c.delivery.recoveryPartitions.Add(1)
				}
				pause(r.Topic, r.Partition)
				delete(wanted, r.Partition)
			}
		}
	}
	return nil
}
