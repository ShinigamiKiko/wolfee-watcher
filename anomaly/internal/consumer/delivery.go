package consumer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/pkg/alerts/runtimepolicy"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

const attemptTimeout = 10 * time.Second

var (
	errBadJSON      = errors.New("invalid runtime JSON")
	errBadFrame     = errors.New("corrupt runtime frame")
	errBaselineText = errors.New("NUL in baseline identity")
)

func quarantineTopic(topic string) string {
	name := os.Getenv("KAFKA_DLQ_TOPIC")
	if name == "" || name == topic {
		if name == topic {
			slog.Error("invalid_anomaly_quarantine_topic", "topic", topic)
		}
		return topic + "-quarantine"
	}
	return name
}

// Restrict quarantine to input-specific failures. Schema, connectivity, policy
// lookup and capacity failures must keep this batch's offsets pending.
func rejectReason(err error) string {
	switch {
	case errors.Is(err, errBadJSON):
		return "malformed_json"
	case errors.Is(err, errBadFrame):
		return "malformed_frame"
	case errors.Is(err, errBaselineText):
		return "invalid_baseline_text"
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "22021", "22P05", "22001", "22003", "22007", "22008", "22P02":
			return pg.Code
		}
	}
	return ""
}

func lostGeneration(err error) bool {
	return errors.Is(err, kerr.RebalanceInProgress) || errors.Is(err, kerr.IllegalGeneration) || errors.Is(err, kerr.UnknownMemberID)
}

// Retry the same operation, never evaluate the source again on a transient
// failure. The parent context controls the retry horizon and each attempt has
// its own deadline. A permanent write error is returned for quarantine.
func (c *Consumer) retry(ctx context.Context, stage string, failures *atomic.Int64, r *kgo.Record, fn func(context.Context) error) error {
	for backoff := 250 * time.Millisecond; ; backoff = min(10*time.Second, 2*backoff) {
		if err := ctx.Err(); err != nil {
			return err
		}
		attempt, cancel := context.WithTimeout(ctx, attemptTimeout)
		err := fn(attempt)
		cancel()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		failures.Add(1)
		attrs := []any{"cluster", c.cluster, "stage", stage, "error_type", fmt.Sprintf("%T", err)}
		if r != nil {
			attrs = append(attrs, "topic", r.Topic, "partition", r.Partition, "offset", r.Offset, "member", runtimewire.OffsetID(r))
		}
		var pg *pgconn.PgError
		if errors.As(err, &pg) {
			attrs = append(attrs, "sqlstate", pg.Code)
		}
		slog.Warn("anomaly_delivery_failed", attrs...)
		if (stage == "persist" && rejectReason(err) != "") || (stage == "commit" && lostGeneration(err)) || errors.Is(err, kgo.ErrClientClosed) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
	}
}

func (c *Consumer) persistRecord(ctx context.Context, r *kgo.Record) error {
	var ev map[string]any
	if !utf8.Valid(r.Value) || json.Unmarshal(r.Value, &ev) != nil || ev == nil {
		// runtimewire.Visit passes the original bytes through for invalid frames.
		if bytes.HasPrefix(r.Value, []byte("\x00ww.tracee/")) {
			return errBadFrame
		}
		return errBadJSON
	}
	// JSON permits an escaped NUL, PostgreSQL text and jsonb do not. Keep
	// invalid identities out of the dirty baseline so they cannot stall every
	// subsequent flush. Unrelated argument data does not enter the baseline.
	if bytes.Contains(r.Value, []byte(`\u0000`)) {
		for _, field := range []string{"namespace", "pod", "podUID", "pod_uid"} {
			if strings.ContainsRune(strVal(ev, field), 0) {
				return errBaselineText
			}
		}
		path := execBinaryPath(ev, &AnomalyEvent{SrcProcess: strVal(ev, "process")})
		if strings.ContainsRune(path, 0) {
			return errBaselineText
		}
	}
	detections := c.evaluateEventAt(ctx, ev, r.Timestamp)
	if len(detections) == 0 {
		return nil
	}
	sourceID := strVal(ev, "event_id")
	if sourceID == "" {
		sourceID = strVal(ev, "id")
	}
	var ruleID string
	err := c.retry(ctx, "policy", &c.emitFailures, r, func(attempt context.Context) error {
		var err error
		ruleID, err = runtimepolicy.FirstMatchAt(attempt, c.pool, r.Value, r.Timestamp)
		return err
	})
	if err != nil {
		return err
	}
	// A single record may produce several detections. Preserve the successful
	// ones even if a different detection needs operator review in quarantine.
	var rejected error
	for _, a := range detections {
		if err := ctx.Err(); err != nil {
			return err
		}
		a.PolicyID, a.SourceID = ruleID, sourceID
		if ruleID != "" {
			c.delivery.selected.Add(1)
		}
		if !a.groupable() && c.isDuplicate(a) {
			c.delivery.duplicates.Add(1)
			continue
		}
		if ruleID != "" {
			var saved bool
			err := c.retry(ctx, "persist", &c.emitFailures, r, func(attempt context.Context) error {
				var err error
				if a.groupable() {
					saved, err = c.emitGrouped(attempt, a, r)
				} else {
					saved, err = c.emit(attempt, a, r)
				}
				return err
			})
			if err != nil {
				if rejectReason(err) == "" {
					return err
				}
				rejected = err
				continue
			}
			if !saved {
				c.delivery.duplicates.Add(1)
				continue
			}
			c.delivery.persisted.Add(1)
		} else {
			a.ID = fmt.Sprintf("%s:%d:%s:%s", r.Topic, r.Partition, runtimewire.OffsetID(r), a.Kind)
			if !c.liveOccurrence(a, r) {
				c.delivery.duplicates.Add(1)
				continue
			}
			data, err := json.Marshal(a)
			if err != nil {
				rejected = errBadJSON
				continue
			}
			c.bcast.Broadcast(data)
			c.delivery.liveOnly.Add(1)
		}
		if !a.groupable() {
			c.markEmitted(a)
		}
		c.anomalies.Add(1)
	}
	return rejected
}

// A synchronous idempotent producer may wait past its context deadline when
// the broker accepted the request but its response is missing. Keep exactly
// one outstanding acknowledgement across retries of this serial batch. A
// timed out wait must never enqueue the same record a second time.
func confirmedProducer(produce func(context.Context, *kgo.Record, func(*kgo.Record, error))) func(context.Context, *kgo.Record) error {
	var pending chan error
	return func(ctx context.Context, record *kgo.Record) error {
		if pending == nil {
			ack := make(chan error, 1)
			pending = ack
			produce(ctx, record, func(_ *kgo.Record, err error) { ack <- err })
		}
		select {
		case err := <-pending:
			pending = nil
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *Consumer) quarantine(ctx context.Context, r *kgo.Record, reason string, produce func(context.Context, *kgo.Record) error) error {
	headers := []kgo.RecordHeader{
		{Key: "reason", Value: []byte(reason)},
		{Key: "source", Value: []byte("anomaly-v1")},
		{Key: "cluster", Value: []byte(c.cluster)},
		{Key: "source_topic", Value: []byte(r.Topic)},
		{Key: "source_partition", Value: []byte(strconv.Itoa(int(r.Partition)))},
		{Key: "source_offset", Value: []byte(strconv.FormatInt(r.Offset, 10))},
		{Key: "source_member", Value: []byte(runtimewire.OffsetID(r))},
	}
	err := c.retry(ctx, "quarantine", &c.delivery.quarantineFailures, r, func(attempt context.Context) error {
		return produce(attempt, &kgo.Record{Topic: c.dlqTopic, Key: r.Key, Value: r.Value, Headers: headers})
	})
	if err != nil {
		return err
	}
	c.delivery.quarantined.Add(1)
	if reason == "malformed_json" || reason == "malformed_frame" {
		c.delivery.malformed.Add(1)
	} else {
		c.delivery.rejected.Add(1)
	}
	slog.Warn("anomaly_quarantined", "cluster", c.cluster, "topic", r.Topic, "partition", r.Partition, "offset", r.Offset, "member", runtimewire.OffsetID(r), "reason", reason, "dlq_topic", c.dlqTopic)
	return nil
}

// The caller holds BlockRebalanceOnPoll for this entire operation. A packed
// offset is indivisible: each member and all dirty baseline state must be
// durable before any offset in this poll can advance.
func (c *Consumer) deliverBatch(ctx context.Context, fetches kgo.Fetches, flush, commit func(context.Context) error, produce func(context.Context, *kgo.Record) error) error {
	if fetches.Empty() {
		return nil
	}
	s := &c.delivery
	defer s.pendingSince.Store(0)
	for it := fetches.RecordIter(); !it.Done(); {
		err := runtimewire.Visit(it.Next(), func(r *kgo.Record) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			s.pendingSince.Store(time.Now().UnixNano())
			if err := c.persistRecord(ctx, r); err != nil {
				reason := rejectReason(err)
				if reason == "" {
					return err
				}
				if err := c.quarantine(ctx, r, reason, produce); err != nil {
					return err
				}
			}
			c.processed.Add(1)
			c.lastRecordAt.Store(time.Now().UnixNano())
			return nil
		})
		if err != nil {
			return err
		}
	}
	s.pendingSince.Store(time.Now().UnixNano())
	if err := c.retry(ctx, "flush", &s.flushErrors, nil, flush); err != nil {
		return err
	}
	s.pendingSince.Store(time.Now().UnixNano())
	if err := c.retry(ctx, "commit", &s.commitErrors, nil, commit); err != nil {
		return err
	}
	s.commits.Add(1)
	s.lastCommitAt.Store(time.Now().UnixNano())
	return nil
}
