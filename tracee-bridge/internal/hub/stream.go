package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

func (h *Hub) historyLoop() {
	for {
		if h.ctx.Err() != nil {
			return
		}
		fetches := h.historyConsumer.PollFetches(h.ctx)
		if errs := fetches.Errors(); len(errs) > 0 {
			for _, e := range errs {
				if h.ctx.Err() == nil {
					slog.Error("kafka_history_fetch_failed", "component", "tracee-bridge/hub", "topic", e.Topic, "partition", e.Partition, "error", e.Err)
				}
			}
		}
		runtimewire.Each(fetches, func(r *kgo.Record) {
			data := r.Value
			replayed := !r.Timestamp.IsZero() && r.Timestamp.Before(h.startedAt)
			if replayed {
				h.cntBackfilled.Add(1)
			}

			h.remember(data)

		})
	}
}

func (h *Hub) remember(data []byte) {
	// Kafka may retain the entire fetch buffer through a single record value.
	raw := bytes.Clone(data)
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.memHistory) < int(streamMaxMem) {
		h.memHistory = append(h.memHistory, raw)
		return
	}
	h.memHistory[h.historyStart] = raw
	h.historyStart = (h.historyStart + 1) % len(h.memHistory)
}

// Return immutable records in arrival order. Decoding happens outside the lock.
func (h *Hub) historySnapshot(limit int) [][]byte {
	h.mu.RLock()
	defer h.mu.RUnlock()
	n := len(h.memHistory)
	if n == 0 {
		return nil
	}
	count := min(n, limit)
	first := (h.historyStart + n - count) % n
	tail := min(count, n-first)
	out := make([][]byte, 0, count)
	out = append(out, h.memHistory[first:first+tail]...)
	return append(out, h.memHistory[:count-tail]...)
}

type HistoryFilter struct{ Namespace, Pod, Container string }

func (h *Hub) GetWindowHistory(ctx context.Context, hours int, limit int64, filter HistoryFilter) ([]json.RawMessage, bool, error) {
	if hours <= 0 {
		hours = 6
	}
	if limit <= 0 {
		limit = historyReplayCap
	}
	cutoff := time.Now().Add(-time.Duration(min(hours, 24)) * time.Hour)
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	records := h.historySnapshot(int(streamMaxMem))
	out := make([]json.RawMessage, 0)
	truncated := false
	for i := len(records) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		raw := records[i]
		var e struct {
			Ts                        time.Time
			Namespace, Pod, Container string
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			continue
		}
		if !e.Ts.IsZero() && e.Ts.Before(cutoff) {
			continue
		}
		if filter.Namespace != "" && filter.Namespace != e.Namespace ||
			filter.Pod != "" && filter.Pod != e.Pod ||
			filter.Container != "" && filter.Container != e.Container {
			continue
		}
		if int64(len(out)) == limit {
			truncated = true
			break
		}
		out = append(out, raw)
	}
	slices.Reverse(out)
	return out, truncated, nil
}

func (h *Hub) RecentEvents(limit int64) ([][]byte, string) {
	if limit <= 0 || limit > historyReplayCap {
		limit = historyReplayCap
	}
	records := h.historySnapshot(int(limit))
	out := make([][]byte, 0, len(records))
	lastID := "0"
	for _, raw := range records {
		if !json.Valid(raw) {
			continue
		}
		out = append(out, raw)
		var e struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(raw, &e); err == nil && e.ID > 0 {
			lastID = strconv.FormatInt(e.ID, 10)
		}
	}
	return out, lastID
}
