package hub

import (
	"context"

	"log/slog"

	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func (h *Hub) Broadcast(ev *mapper.UIEvent) {
	if err := h.Publish(h.ctx, ev); err != nil {
		slog.Warn("kafka_produce_failed", "error", err)
	}
}

// Publish returns only after Kafka acknowledges the record. Callers retain their
// durable input until this succeeds.
func (h *Hub) Publish(ctx context.Context, ev *mapper.UIEvent) error {
	return h.PublishBatch(ctx, []*mapper.UIEvent{ev})
}

func (h *Hub) PublishBatch(ctx context.Context, events []*mapper.UIEvent) error {
	return h.PublishTracked(ctx, events, func(int, bool) {})
}

func (h *Hub) sendToClient(c *client, data []byte) {
	if c.closed.Load() {
		return
	}
	select {
	case c.ch <- data:
		c.drops.Store(0)
	default:
		h.cntSSEDrops.Add(1)
		if c.drops.Add(1) >= h.maxClientDrops {
			h.mu.Lock()
			delete(h.clients, c)
			h.mu.Unlock()
			c.close()
			h.cntSSEEvict.Add(1)
		}
	}
}
