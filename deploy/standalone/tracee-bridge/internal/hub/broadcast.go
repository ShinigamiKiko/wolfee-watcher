package hub

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/twmb/franz-go/pkg/kgo"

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
	records := make([]*kgo.Record, 0, len(events))
	for _, ev := range events {
		data, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		records = append(records, &kgo.Record{Value: data, Key: []byte(ev.Namespace + "/" + ev.Pod)})
	}
	h.cntReceived.Add(int64(len(events)))
	var keys map[[32]byte]bool
	if h.packRepeats {
		records, keys = h.groups.pack(events, records)
	}
	if err := h.writeRecords(ctx, records...); err != nil {
		return err
	}
	if keys != nil {
		h.groups.remember(keys)
		h.packedSavings.Add(int64(len(events) - len(records)))
	}
	h.cntPassed.Add(int64(len(events)))
	return nil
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

func (h *Hub) writeRecords(ctx context.Context, records ...*kgo.Record) error {
	if h.produceRecords != nil {
		return h.produceRecords(ctx, records...)
	}
	return h.producer.ProduceSync(ctx, records...).FirstErr()
}
