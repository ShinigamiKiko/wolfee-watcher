package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func (h *Hub) PublishedQuarantineCount() uint64 { return h.publishQuarantined.Load() }

// A failed broker batch can mark all its records with the same error. Retry
// the suspect calls as individual, unpacked records before isolating any.
// Connection, ACL and clock failures never prove that the payload is bad.
func payloadError(err error) bool {
	return errors.Is(err, kerr.MessageTooLarge) || errors.Is(err, kerr.RecordListTooLarge) || errors.Is(err, kerr.InvalidRecord)
}

func (h *Hub) produce(ctx context.Context, records ...*kgo.Record) kgo.ProduceResults {
	if h.produceResults != nil {
		return h.produceResults(ctx, records...)
	}
	if h.produceRecords != nil {
		err := h.produceRecords(ctx, records...)
		out := make(kgo.ProduceResults, len(records))
		for i, r := range records {
			out[i] = kgo.ProduceResult{Record: r, Err: err}
		}
		return out
	}
	return h.producer.ProduceSync(ctx, records...)
}

func (h *Hub) isolate(ctx context.Context, r *kgo.Record) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	one := &kgo.Record{Key: r.Key, Value: r.Value}
	result := h.produce(ctx, one)
	if len(result) != 1 || result[0].Record != one {
		return false, errors.New("missing isolated Kafka acknowledgement")
	}
	err := result[0].Err
	base := os.Getenv("DELIVERY_SPOOL_DIR")
	if err == nil || !payloadError(err) || base == "" {
		return false, err
	}
	if err = alerts.QuarantineRecord(filepath.Join(base, "tracee-publish-quarantine"), one.Value, "kafka_rejected"); err != nil {
		return false, fmt.Errorf("durable Kafka quarantine: %w", err)
	}
	h.publishQuarantined.Add(1)
	slog.Warn("tracee_publish_quarantined", "error", result[0].Err, "bytes", len(one.Value))
	return true, nil
}

// PublishTracked reports individual durable acknowledgements to the spool
// worker. Kafka completion order can differ from input order across partitions.
func (h *Hub) PublishTracked(ctx context.Context, events []*mapper.UIEvent, settle func(int, bool)) error {
	if len(events) == 0 {
		return nil
	}
	original := make([]*kgo.Record, 0, len(events))
	for _, ev := range events {
		data, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		original = append(original, &kgo.Record{Value: data, Key: []byte(ev.Namespace + "/" + ev.Pod)})
	}
	h.cntReceived.Add(int64(len(events)))
	records := original
	var keys map[[32]byte]bool
	if h.packRepeats {
		records, keys = h.groups.pack(events, original)
	}
	results := h.produce(ctx, records...)
	if len(results) != len(records) {
		return errors.New("incomplete Kafka acknowledgements")
	}
	if results.FirstErr() == nil {
		if keys != nil {
			h.groups.remember(keys)
			h.packedSavings.Add(int64(len(events) - len(records)))
		}
		h.cntPassed.Add(int64(len(events)))
		for i := range events {
			settle(i, false)
		}
		return nil
	}
	// Decode packed member counts only on failure. The success path stays O(n)
	// without re-expanding frames or allocating a result map.
	byRecord := make(map[*kgo.Record]error, len(results))
	for _, result := range results {
		byRecord[result.Record] = result.Err
	}
	var firstErr error
	i := 0
	for _, r := range records {
		err, ok := byRecord[r]
		if !ok {
			return errors.New("missing Kafka acknowledgement")
		}
		calls, decodeErr := runtimewire.Decode(r.Value)
		if decodeErr != nil {
			return decodeErr
		}
		for range max(1, len(calls)) {
			failure := err
			isolated := false
			if payloadError(err) {
				isolated, failure = h.isolate(ctx, original[i])
			}
			if failure == nil {
				settle(i, isolated)
				if !isolated {
					h.cntPassed.Add(1)
				}
			} else if firstErr == nil {
				firstErr = failure
			}
			i++
		}
	}
	return firstErr
}
