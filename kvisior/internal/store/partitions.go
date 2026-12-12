package store

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

const (
	ForensicEventTTL = 24 * time.Hour
	BinaryEventTTL   = 24 * time.Hour
	ContainerLogTTL  = 24 * time.Hour

	partitionsAheadHours    = 48
	schemaPartitionedTables = "container_logs, audit_events"
)

const (
	sweepBatchSize  = 10000
	sweepMaxBatches = 500
)

func (s *Store) sweepExpiredRows(ctx context.Context, table string, ttl time.Duration) (int64, error) {
	interval := fmt.Sprintf("%d seconds", int64(ttl.Seconds()))
	query := fmt.Sprintf(`
		DELETE FROM %s
		WHERE ctid IN (
			SELECT ctid FROM %s WHERE ts < NOW() - $1::interval LIMIT %d
		)`, table, table, sweepBatchSize)

	var total int64
	for batch := 0; batch < sweepMaxBatches; batch++ {
		tag, err := s.pool.Exec(ctx, query, interval)
		if err != nil {
			return total, err
		}
		n := tag.RowsAffected()
		total += n
		if n < sweepBatchSize {
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	return total, nil
}

func (s *Store) MaintainPartitions(ctx context.Context) error {
	return maintainPartitions(ctx, s.pool)
}

func maintainPartitions(ctx context.Context, db execer) error {
	retentionHours := int(ContainerLogTTL.Hours()) + 2
	keep, known := auditSweepRetention()
	auditHours := int(keep.Hours()) + 2
	var auditArg *int
	if known {
		auditArg = &auditHours
	}
	var created, dropped int
	if err := db.QueryRow(ctx,
		`SELECT created, dropped FROM ww_maintain_partitions($1, $2, $3)`,
		retentionHours, partitionsAheadHours, auditArg).Scan(&created, &dropped); err != nil {
		return err
	}
	if created > 0 || dropped > 0 {
		slog.Info("partitions_maintained", "component", "kvisior/store", "created", created, "dropped", dropped, "log_retention_h", retentionHours, "audit_retention_h", auditHours)
	}
	return nil
}

func sweepIngested(ctx context.Context, db execer) error {
	if err := maintainPartitions(ctx, db); err != nil {
		return fmt.Errorf("partition maintenance (%s ingestion stalls once pre-created "+
			"partitions run out): %w", schemaPartitionedTables, err)
	}

	if tag, err := db.Exec(ctx,
		`DELETE FROM log_cursors WHERE updated_at < NOW() - INTERVAL '48 hours'`); err != nil {
		return fmt.Errorf("log_cursors: %w", err)
	} else if n := tag.RowsAffected(); n > 0 {
		slog.Info("log_cursors_swept", "component", "kvisior/store", "dropped", n)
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
