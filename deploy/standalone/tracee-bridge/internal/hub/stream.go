package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"log"
	"net/http"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

func (h *Hub) sseFanOutLoop() {
	for {
		if h.ctx.Err() != nil {
			return
		}
		fetches := h.sseConsumer.PollFetches(h.ctx)
		if errs := fetches.Errors(); len(errs) > 0 {
			for _, e := range errs {
				if h.ctx.Err() == nil {
					log.Printf("[hub] sse consumer error: topic=%s partition=%d: %v", e.Topic, e.Partition, e.Err)
				}
			}
			continue
		}
		runtimewire.Each(fetches, func(r *kgo.Record) {
			data := r.Value

			h.remember(data)

			h.mu.RLock()
			clients := make([]*client, 0, len(h.clients))
			for c := range h.clients {
				clients = append(clients, c)
			}
			h.mu.RUnlock()
			for _, c := range clients {
				h.sendToClient(c, data)
			}
		})
	}
}

func (h *Hub) ServeSSE(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("X-Accel-Buffering", "no")

	c := newClient(chanBuf)
	hist := h.getHistory()
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.clients, c)
		h.mu.Unlock()
		c.close()
	}()

	if h.debugLogs {
		log.Printf("[sse] connected remote=%s history=%d pg=%v", r.RemoteAddr, len(hist), h.pool != nil)
	}
	write := func(data []byte) bool {
		buf := make([]byte, 0, len(data)+8)
		buf = append(buf, "data: "...)
		buf = append(buf, data...)
		buf = append(buf, '\n', '\n')
		_, err := w.Write(buf)
		return err == nil
	}
	for _, data := range hist {
		if !write(data) {
			return
		}
	}
	fl.Flush()

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-c.done:
			return
		case <-heartbeat.C:
			if _, err := w.Write([]byte(": heartbeat\n\n")); err != nil {
				return
			}
			fl.Flush()
		case data := <-c.ch:
			if !write(data) {
				return
			}
			fl.Flush()
		}
	}
}

func (h *Hub) GetEventsSince(_ string) ([]StreamEvent, error) {
	history := h.getHistory()
	out := make([]StreamEvent, len(history))
	for i, d := range history {
		out[i] = StreamEvent{Data: d}
	}
	return out, nil
}

func (h *Hub) GetWindowHistory(ctx context.Context, hours int, limit int64, namespace, pod, container string) ([][]byte, bool, error) {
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
	if h.pool != nil {
		rows, err := h.pool.Query(ctx, `SELECT data FROM runtime_events
			WHERE ts >= $1 AND ($2 = '' OR data->>'namespace' = $2)
			  AND ($3 = '' OR data->>'pod' = $3)
			  AND ($4 = '' OR data->>'container' = $4)
			ORDER BY id DESC LIMIT $5`, cutoff, namespace, pod, container, limit+1)
		if err != nil {
			return nil, false, err
		}
		defer rows.Close()
		var out [][]byte
		for rows.Next() {
			var data []byte
			if err := rows.Scan(&data); err != nil {
				return nil, false, err
			}
			out = append(out, data)
		}
		if err := rows.Err(); err != nil {
			return nil, false, err
		}
		truncated := int64(len(out)) > limit
		if truncated {
			out = out[:limit]
		}
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
		return out, truncated, nil
	}
	type eventTs struct {
		Ts time.Time `json:"ts"`
	}
	var out [][]byte
	for _, raw := range h.getHistory() {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		var e eventTs
		if err := json.Unmarshal(raw, &e); err != nil {
			continue
		}
		if !e.Ts.IsZero() && e.Ts.Before(cutoff) {
			continue
		}
		if namespace != "" || pod != "" || container != "" {
			var fields struct {
				Namespace string `json:"namespace"`
				Pod       string `json:"pod"`
				Container string `json:"container"`
			}
			if json.Unmarshal(raw, &fields) != nil || (namespace != "" && namespace != fields.Namespace) || (pod != "" && pod != fields.Pod) || (container != "" && container != fields.Container) {
				continue
			}
		}
		out = append(out, raw)
	}
	if int64(len(out)) > limit {
		out = out[len(out)-int(limit):]
		return out, true, nil
	}
	return out, false, nil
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

func (h *Hub) getHistory() [][]byte {
	return h.historySnapshot(int(streamMaxMem))
}
