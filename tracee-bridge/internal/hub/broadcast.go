package hub

import (
	"context"
	"encoding/json"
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
		records = append(records, &kgo.Record{Value: data, Key: []byte(ev.Namespace + "/" + ev.Pod)})
	}
	h.cntReceived.Add(int64(len(records)))
	if err := h.producer.ProduceSync(ctx, records...).FirstErr(); err != nil {
		return err
	}
	h.cntPassed.Add(int64(len(records)))
	return nil
}
