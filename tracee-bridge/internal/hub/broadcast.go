package hub

import (
	"context"
	"encoding/json"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func (h *Hub) PublishBatch(ctx context.Context, events []*mapper.UIEvent) error {
	records := make([]*kgo.Record, 0, len(events))
	for _, ev := range events {
		data, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if len(data) > 9_000_000 {
			return kerr.MessageTooLarge
		}
		records = append(records, &kgo.Record{Value: data, Key: []byte(ev.Namespace + "/" + ev.Pod)})
	}
	h.cntReceived.Add(int64(len(events)))
	var keys map[[32]byte]bool
	if h.packRepeats {
		records, keys = h.groups.pack(events, records)
	}
	if err := h.producer.ProduceSync(ctx, records...).FirstErr(); err != nil {
		return err
	}
	if keys != nil {
		h.groups.remember(keys)
		h.packedSavings.Add(int64(len(events) - len(records)))
	}
	h.cntPassed.Add(int64(len(events)))
	return nil
}
