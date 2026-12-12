package store

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	ForensicEventTTL = 24 * time.Hour
	BinaryEventTTL   = 24 * time.Hour
	ContainerLogTTL  = 24 * time.Hour

	partitionsAheadHours           = 48
	partitionMaintenanceLock int64 = 0x77770009
)

const (
	sweepBatchSize  = 10000
	sweepMaxBatches = 500
)

func (s *Store) sweepExpiredRows(ctx context.Context, table string, ttl time.Duration) (int64, error) {
	interval := fmt.Sprintf("%d seconds", int64(ttl.Seconds()))
	batchSize := sweepBatchSize
	if table == "binary_exec_events" {
		// Deleting one group also deletes all of its delivery receipts.
		// Keep transactions smaller without reducing the hourly row budget.
		batchSize = 500
	}
	query := fmt.Sprintf(`
		DELETE FROM %s
		WHERE ctid IN (
			SELECT ctid FROM %s WHERE ts < NOW() - $1::interval LIMIT %d
		)`, table, table, batchSize)

	var total int64
	for batch := 0; batch < sweepMaxBatches*sweepBatchSize/batchSize; batch++ {
		tag, err := s.pool.Exec(ctx, query, interval)
		if err != nil {
			return total, err
		}
		n := tag.RowsAffected()
		total += n
		if n < int64(batchSize) {
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	return total, nil
}

// Keep DDL off the retention transaction. Even if old partitions are in
// use, committing the next 48 hours must not depend on dropping old ones.
func (s *Store) RunPartitions(ctx context.Context) {
	for ctx.Err() == nil {
		delay := time.Hour
		// The initial settings refresh runs concurrently. Retry promptly if
		// this pass could only maintain future partitions.
		if _, known := auditSweepRetention(); !known {
			delay = auditRetentionReload
		}
		if err := s.MaintainPartitions(ctx); err != nil && ctx.Err() == nil {
			slog.Error("partition_maintenance_failed", "error", err)
			delay = time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func partitionLock(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='3s'`); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, partitionMaintenanceLock)
	return err
}

func (s *Store) MaintainPartitions(ctx context.Context) error {
	for _, drop := range []bool{false, true} {
		task, cancel := context.WithTimeout(ctx, 60*time.Second)
		var created, dropped int
		err := pgx.BeginFunc(task, s.pool, func(tx pgx.Tx) error {
			if err := partitionLock(task, tx); err != nil {
				return err
			}
			// Re-read the authoritative window while serialised with settings
			// changes. Never expire audit data during an unknown retention period.
			keep, known := auditSweepRetention()
			var hours *int
			if known {
				h := int(keep.Hours())
				ready, err := s.tableReady(task, tx, "platform_settings")
				if err != nil {
					return err
				}
				if ready {
					err = tx.QueryRow(task, `SELECT (value->>'hours')::int FROM platform_settings WHERE key=$1`, auditRetentionKey).Scan(&h)
					if err != nil && err != pgx.ErrNoRows {
						return err
					}
					if err == pgx.ErrNoRows && drop {
						return nil
					}
				}
				n := clampRetentionHours(h) + 2
				hours = &n
			}
			return tx.QueryRow(task, `SELECT created,dropped FROM ww_maintain_partitions($1,$2,$3,$4)`,
				int(ContainerLogTTL.Hours())+2, partitionsAheadHours, hours, drop).Scan(&created, &dropped)
		})
		cancel()
		if err != nil {
			return err
		}
		if created+dropped > 0 {
			slog.Info("partitions_maintained", "component", "kvisior/store", "created", created, "dropped", dropped, "ahead_hours", partitionsAheadHours)
		}
	}
	return nil
}

func (s *Store) sweepUnpartitioned(ctx context.Context) {
	// Keep cutoffs for the longer anomaly replay horizon as well.
	if _, err := s.pool.Exec(ctx, `DELETE FROM public.forensic_clear_cutoffs WHERE cleared_at < NOW() - INTERVAL '30 days'`); err != nil {
		slog.Error("retention_sweep_failed", "component", "kvisior/store", "table", "forensic_clear_cutoffs", "error", err)
	}
	for _, t := range []struct {
		table string
		ttl   time.Duration
	}{
		{"forensic_events", ForensicEventTTL},
		{"binary_exec_events", BinaryEventTTL},
	} {
		dropped, err := s.sweepExpiredRows(ctx, t.table, t.ttl)
		if err != nil {
			slog.Error("retention_sweep_failed", "component", "kvisior/store", "table", t.table, "error", err, "dropped", dropped)
			continue
		}
		if dropped > 0 {
			slog.Info("retention_swept", "component", "kvisior/store", "table", t.table, "dropped", dropped)
		}
	}
}

func partitionedTS(ts time.Time, ttl time.Duration) (time.Time, bool) {
	now := time.Now()
	if ts.Before(now.Add(-ttl)) {
		return ts, false
	}
	if ts.After(now.Add(time.Hour)) {
		return now, true
	}
	return ts, true
}
