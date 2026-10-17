package hub

import (
	"encoding/json"
	"log/slog"
	"strconv"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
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
			continue
		}
		fetches.EachRecord(func(r *kgo.Record) {
			data := r.Value
			replayed := !r.Timestamp.IsZero() && r.Timestamp.Before(h.startedAt)
			if replayed {
				h.cntBackfilled.Add(1)
			}

			h.mu.Lock()
			h.memHistory = append(h.memHistory, data)
			if int64(len(h.memHistory)) > streamMaxMem {
				trimmed := make([][]byte, streamMaxMem)
				copy(trimmed, h.memHistory[len(h.memHistory)-int(streamMaxMem):])
				h.memHistory = trimmed
			}
			h.mu.Unlock()

			if !replayed && h.alerter != nil && h.alerter.RuleCount() > 0 {
				var ev mapper.UIEvent
				if err := json.Unmarshal(data, &ev); err == nil {
					h.alerter.Evaluate(&ev)
				}
			}
		})
	}
}

func (h *Hub) GetWindowHistory(hours int, limit int64) ([][]byte, bool, error) {
	if hours <= 0 {
		hours = 6
	}
	if hours > 24 {
		hours = 24
	}
	if limit <= 0 {
		limit = historyReplayCap
	}
	cutoff := time.Now().Add(-time.Duration(hours) * time.Hour)
	h.mu.RLock()
	defer h.mu.RUnlock()
	type eventTs struct {
		Ts time.Time `json:"ts"`
	}
	var out [][]byte
	for _, raw := range h.memHistory {
		var e eventTs
		if err := json.Unmarshal(raw, &e); err != nil {
			continue
		}
		if !e.Ts.IsZero() && e.Ts.Before(cutoff) {
			continue
		}
		out = append(out, raw)
	}
	if int64(len(out)) > limit {
		out = out[len(out)-int(limit):]
		return out, true, nil
	}
	return out, false, nil
}

func (h *Hub) RecentEvents(limit int64) ([][]byte, string) {
	if limit <= 0 || limit > historyReplayCap {
		limit = historyReplayCap
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	start := 0
	if int64(len(h.memHistory)) > limit {
		start = len(h.memHistory) - int(limit)
	}
	out := make([][]byte, 0, len(h.memHistory)-start)
	lastID := "0"
	for _, raw := range h.memHistory[start:] {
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
