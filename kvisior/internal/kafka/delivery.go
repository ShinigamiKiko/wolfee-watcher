package kafka

import (
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"
)

// These are cumulative counts of expanded calls for one consumer since startup.
// PostgreSQL replays that leave the stored row unchanged do not increment saved.
type deliveryStats struct {
	processed     atomic.Int64
	selected      atomic.Int64
	saved         atomic.Int64
	commitErrors  atomic.Int64
	retries       atomic.Int64
	lastProcessed atomic.Int64
	lastEvent     atomic.Int64
}

func deliverySampleID(ev map[string]any) string {
	// The standalone mapper names its digest id. The other mapper uses event_id
	// alongside a process-local integer id. Never log arbitrary field values.
	id := stringField(ev, "event_id")
	if id == "" {
		id = stringField(ev, "id")
	}
	if len(id) != 64 || !strings.HasPrefix(id, "000") {
		return ""
	}
	for _, ch := range id[3:] {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return ""
		}
	}
	return id
}

func (c *Consumer) processedCall(ev map[string]any) {
	now := time.Now()
	c.delivery.processed.Add(1)
	c.delivery.lastProcessed.Store(now.Unix())
	if ts := sourceTime(ev); !ts.IsZero() {
		c.delivery.lastEvent.Store(ts.Unix())
	} else {
		c.delivery.lastEvent.Store(0)
	}
	if id := deliverySampleID(ev); id != "" {
		slog.Info("tracee_delivery_sample", "cluster", c.cluster, "stage", "processed", "event_id", id)
	}
}

func (c *Consumer) logDelivery(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			last := c.delivery.lastProcessed.Load()
			event := c.delivery.lastEvent.Load()
			age, eventAge := int64(-1), int64(-1)
			if last != 0 {
				age = max(0, now.Unix()-last)
			}
			if event != 0 {
				eventAge = max(0, now.Unix()-event)
			}
			slog.Info("tracee_consumer_stats", "cluster", c.cluster,
				"ready", c.RuntimeReady(), "assigned", c.progress.partitions.Load(), "processed_total", c.delivery.processed.Load(), "selected_total", c.delivery.selected.Load(),
				"saved_total", c.delivery.saved.Load(), "quarantined_total", c.dlqDelivered.Load(),
				"quarantine_failures_total", c.dlqFailed.Load(), "commit_errors_total", c.delivery.commitErrors.Load(),
				"write_retries_total", c.delivery.retries.Load(), "last_processed_unix", last,
				"last_processed_age_sec", age, "last_event_unix", event, "last_event_age_sec", eventAge)
		}
	}
}
