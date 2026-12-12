package baseline

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/pkg/env"
	"github.com/wolfee-watcher/pkg/mtls"
)

const (
	AnomalyEventTTL = 14 * 24 * time.Hour

	AnomalySilentTTL        = 24 * time.Hour
	AnomalyCleanupInterval  = 5 * time.Minute
	anomalyCleanupOpTimeout = 10 * time.Second
	anomalyCleanupBatch     = 1000

	honeypotProbeKind = "honeypot_probe"
)

var HoneypotProbeTTL = env.HoneypotRetention()

func RunAnomalyCleanup(ctx context.Context, pool *pgxpool.Pool) {
	RunClusterCleanup(ctx, pool, mtls.ClusterID())
}
func RunClusterCleanup(ctx context.Context, pool *pgxpool.Pool, cluster string) {
	runCleanup(ctx, pool, &cluster)
}

func RunGlobalCleanup(ctx context.Context, pool *pgxpool.Pool) {
	runCleanup(ctx, pool, nil)
}

func runCleanup(ctx context.Context, pool *pgxpool.Pool, cluster *string) {
	if pool == nil {
		return
	}
	t := time.NewTicker(AnomalyCleanupInterval)
	defer t.Stop()
	slog.Info("cleanup_worker_started", "component", "anomaly-detector/cleanup", "active_ttl", AnomalyEventTTL, "silent_ttl", AnomalySilentTTL, "honeypot_probe_ttl", HoneypotProbeTTL, "sweep", AnomalyCleanupInterval)
	for ctx.Err() == nil {
		sweepAnomalyEvents(ctx, pool, cluster)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func sweepAnomalyEvents(ctx context.Context, pool *pgxpool.Pool, cluster *string) {
	// Each category has a separate time budget, so a backlog of old groups
	// cannot starve the much shorter Silent retention. Receipts cascade.
	for _, scope := range []struct {
		name, predicate string
		ttl             time.Duration
	}{
		{"active", "kind <> $2 AND silenced_at IS NULL AND ts < $3", AnomalyEventTTL},
		{"silent", "kind <> $2 AND silenced_at IS NOT NULL AND silenced_at < $3", AnomalySilentTTL},
		{"honeypot", "kind = $2 AND ts < $3", HoneypotProbeTTL},
	} {
		if ctx.Err() != nil {
			return
		}
		cctx, cancel := context.WithTimeout(ctx, anomalyCleanupOpTimeout)
		// Only the fixed predicates above are interpolated. The standalone
		// worker is cluster-scoped even if passed an empty cluster name.
		query := `WITH expired AS (
			SELECT cluster_id,id FROM anomaly_events WHERE ($1::text IS NULL OR cluster_id=$1) AND ` + scope.predicate + `
			LIMIT $4 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM anomaly_events e USING expired x
		WHERE e.cluster_id=x.cluster_id AND e.id=x.id`
		cutoff := time.Now().Add(-scope.ttl)
		var total int64
		for {
			tag, err := pool.Exec(cctx, query, cluster, honeypotProbeKind, cutoff, anomalyCleanupBatch)
			if err != nil {
				if ctx.Err() == nil {
					slog.Error("anomaly_cleanup_failed", "category", scope.name, "error", err)
				}
				break
			}
			total += tag.RowsAffected()
			if tag.RowsAffected() < anomalyCleanupBatch {
				break
			}
		}
		cancel()
		if total > 0 {
			slog.Info("anomaly_cleanup_deleted", "category", scope.name, "deleted", total, "ttl", scope.ttl)
		}
	}
}
