package kafka

import (
	"context"
	"errors"
	"log/slog"
	"strconv"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

var errMalformed = errors.New("invalid runtime event")

// Only input-dependent failures belong in the DLQ. Connectivity, schema and
// capacity errors must leave the original offset pending.
func permanentRecordError(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "22021", "22P05", "22001", "22003", "22007", "22008", "22P02":
			return pg.Code
		}
	}
	return ""
}

func quarantineRecord(r *kgo.Record, cluster, topic, reason string) *kgo.Record {
	return &kgo.Record{
		Topic: topic, Key: r.Key, Value: r.Value,
		Headers: []kgo.RecordHeader{
			{Key: "reason", Value: []byte(reason)},
			{Key: "source", Value: []byte("policy_consumer")},
			{Key: "cluster", Value: []byte(cluster)},
			{Key: "source_topic", Value: []byte(r.Topic)},
			{Key: "source_partition", Value: []byte(strconv.Itoa(int(r.Partition)))},
			{Key: "source_offset", Value: []byte(strconv.FormatInt(r.Offset, 10))},
			{Key: "source_member", Value: []byte(runtimewire.OffsetID(r))},
		},
	}
}

func (c *Consumer) handleRecord(ctx context.Context, r *kgo.Record) error {
	err := c.processRecordAt(ctx, r.Value, r.Timestamp)
	if err == nil {
		return nil
	}
	reason := permanentRecordError(err)
	if errors.Is(err, errMalformed) {
		reason = "malformed_json"
	}
	if reason == "" {
		return err
	}
	attrs := []any{"cluster", c.cluster, "topic", r.Topic, "partition", r.Partition, "offset", r.Offset, "member", runtimewire.OffsetID(r), "reason", reason, "dlq_topic", c.dlqTopic}
	err = c.retryWrite(ctx, "quarantine_write_failed", attrs, func(attempt context.Context) error {
		rec := quarantineRecord(r, c.cluster, c.dlqTopic, reason)
		if e := c.client.ProduceSync(attempt, rec).FirstErr(); e != nil {
			c.dlqFailed.Add(1)
			return e
		}
		c.dlqDelivered.Add(1)
		return nil
	})
	if err != nil {
		return err
	}
	if reason == "malformed_json" {
		c.malformed.Add(1)
	} else {
		c.rejected.Add(1)
	}
	slog.Warn("runtime_record_quarantined", append(attrs, "malformed_total", c.malformed.Load(), "rejected_total", c.rejected.Load(), "delivered_total", c.dlqDelivered.Load(), "failed_total", c.dlqFailed.Load())...)
	return nil
}
