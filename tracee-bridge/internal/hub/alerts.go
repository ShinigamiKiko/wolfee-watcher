package hub

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

// Alerts have their own offset so live subscribers cannot skip alert rules.
func (h *Hub) runAlerts(brokers []string, topic string) {
	client, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...), kgo.ConsumeTopics(topic),
		kgo.ConsumerGroup("tracee-bridge-alerts"), kgo.DisableAutoCommit(),
		kgo.BlockRebalanceOnPoll(), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
	)
	if err != nil {
		slog.Error("alert_consumer_init_failed", "error", err)
		return
	}
	defer client.Close()
	defer client.AllowRebalance()
	for h.ctx.Err() == nil && !h.alerter.Ready() {
		select {
		case <-h.ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	for h.ctx.Err() == nil {
		fetches := client.PollRecords(h.ctx, 128)
		for _, e := range fetches.Errors() {
			if h.ctx.Err() == nil {
				slog.Warn("alert_consumer_poll_failed", "error", e.Err, "partition", e.Partition)
			}
		}
		for _, record := range fetches.Records() {
			for h.ctx.Err() == nil {
				// A successful empty rules snapshot cannot match any event.
				if h.alerter.RuleCount() == 0 {
					break
				}
				event, err := decodeAlertEvent(record.Value)
				if err != nil {
					q := &kgo.Record{Topic: topic + "-quarantine", Key: []byte(fmt.Sprintf("alerts:%s:%d:%d", record.Topic, record.Partition, record.Offset)), Value: record.Value,
						Headers: []kgo.RecordHeader{{Key:"source_topic",Value:[]byte(record.Topic)}, {Key:"source_partition",Value:[]byte(strconv.FormatInt(int64(record.Partition),10))}, {Key:"source_offset",Value:[]byte(strconv.FormatInt(record.Offset,10))}, {Key:"reason",Value:[]byte(err.Error())}, {Key:"consumer",Value:[]byte("tracee-bridge-alerts")}}}
					if qerr := client.ProduceSync(h.ctx, q).FirstErr(); qerr == nil {
						slog.Error("alert_event_quarantined", "topic", record.Topic, "partition", record.Partition, "offset", record.Offset, "error", err)
						break
					} else { err = fmt.Errorf("quarantine write: %w", qerr) }
				} else {
					err = h.alerter.Evaluate(event)
				}
				if err == nil {
					break
				}
				slog.Error("alert_processing_retry", "partition", record.Partition, "offset", record.Offset, "error", err)
				select {
				case <-h.ctx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		}
		if h.ctx.Err() != nil {
			return
		}
		if err := client.CommitUncommittedOffsets(h.ctx); err != nil {
			slog.Warn("alert_offset_commit_failed", "error", err)
		}
		client.AllowRebalance()
	}
}

// Earlier producers stored a numeric ID. Preserve it as text for matching
// without converting it through float64 or dropping historical events.
func decodeAlertEvent(raw []byte) (*mapper.UIEvent, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, fmt.Errorf("event must be a JSON object")
	}
	if id := bytes.TrimSpace(fields["id"]); len(id) > 0 && id[0] != '"' {
		if bytes.Equal(id, []byte("null")) {
			fields["id"] = json.RawMessage(`""`)
		} else {
			var n json.Number
			if err := json.Unmarshal(id, &n); err != nil {
				return nil, fmt.Errorf("invalid legacy event id: %w", err)
			}
			encoded, err := json.Marshal(n.String())
			if err != nil {
				return nil, err
			}
			fields["id"] = encoded
		}
		encoded, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		raw = encoded
	}
	var event mapper.UIEvent
	if err := json.Unmarshal(raw, &event); err != nil {
		return nil, err
	}
	return &event, nil
}
