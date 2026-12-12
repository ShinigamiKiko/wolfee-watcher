package consumer

import (
	"sync/atomic"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

const stallThreshold = 60 * time.Second

type deliveryState struct {
	running                                              atomic.Bool
	assigned                                             atomic.Int64
	brokerAt, pendingSince, lastCommitAt                 atomic.Int64
	fetchFailedSince, lastFetchFailure                   atomic.Int64
	fetchErrors, flushErrors, commitErrors, commits      atomic.Int64
	malformed, rejected, quarantined, quarantineFailures atomic.Int64
	selected, persisted, duplicates, liveOnly            atomic.Int64
	recoveryPartitions, recoveryIncomplete               atomic.Int64
}

// A successful Fetch response (Kafka API key 1) includes empty fetches. Idle
// topics therefore remain healthy without manufacturing application records.
func (s *deliveryState) OnBrokerRead(_ kgo.BrokerMetadata, key int16, _ int, _, _ time.Duration, err error) {
	if key == 1 && err == nil {
		s.brokerAt.Store(time.Now().UnixNano())
	}
}

func (s *deliveryState) fetchFailed(now time.Time) {
	if last := s.lastFetchFailure.Swap(now.UnixNano()); now.Sub(time.Unix(0, last)) > stallThreshold {
		s.fetchFailedSince.Store(0)
	}
	s.fetchFailedSince.CompareAndSwap(0, now.UnixNano())
}

// DeliveryHealth returns per-process counters, not a row count. Never use
// last_record_at to test liveness: an assigned topic can legitimately be empty.
func (c *Consumer) DeliveryHealth() (bool, map[string]any) {
	s := &c.delivery
	now := time.Now()
	age := func(n int64) time.Duration {
		if n == 0 {
			return 0
		}
		return max(0, now.Sub(time.Unix(0, n)))
	}
	stamp := func(n int64) string {
		if n == 0 {
			return ""
		}
		return time.Unix(0, n).UTC().Format(time.RFC3339Nano)
	}
	running, assigned := s.running.Load(), s.assigned.Load()
	pending, broker := s.pendingSince.Load(), s.brokerAt.Load()
	stalled := age(pending) >= stallThreshold
	if pending == 0 {
		stalled = broker == 0 || age(broker) >= stallThreshold ||
			(age(s.fetchFailedSince.Load()) >= stallThreshold && age(s.lastFetchFailure.Load()) < stallThreshold)
	}
	ready := running && assigned > 0 && !stalled
	return ready, map[string]any{
		"context_restored": s.recoveryPartitions.Load(), "context_incomplete": s.recoveryIncomplete.Load(),
		"running": running, "assigned": assigned, "stalled": stalled && assigned > 0,
		"pending_seconds": int64(age(pending) / time.Second),
		"last_fetch_at":   stamp(broker), "last_record_at": stamp(c.lastRecordAt.Load()), "last_commit_at": stamp(s.lastCommitAt.Load()),
		"processed": c.processed.Load(), "anomalies": c.anomalies.Load(), "selected": s.selected.Load(), "persisted": s.persisted.Load(),
		"duplicates": s.duplicates.Load(), "live_only": s.liveOnly.Load(), "emit_failures": c.emitFailures.Load(),
		"fetch_errors": s.fetchErrors.Load(), "flush_errors": s.flushErrors.Load(), "commit_errors": s.commitErrors.Load(), "commits": s.commits.Load(),
		"malformed": s.malformed.Load(), "rejected": s.rejected.Load(), "quarantined": s.quarantined.Load(), "quarantine_failures": s.quarantineFailures.Load(),
	}
}
