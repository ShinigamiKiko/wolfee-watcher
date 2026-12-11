package baseline

import (
	"context"
	"fmt"
	"github.com/wolfee-watcher/pkg/env"
	"github.com/wolfee-watcher/pkg/mtls"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	AnomalyEventTTL = 14 * 24 * time.Hour

	AnomalySilentTTL        = 24 * time.Hour
	AnomalyCleanupInterval  = 5 * time.Minute
	anomalyCleanupOpTimeout = 10 * time.Second

	honeypotProbeKind = "honeypot_probe"
)

var HoneypotProbeTTL = env.HoneypotRetention()

func RunAnomalyCleanup(ctx context.Context, pool *pgxpool.Pool) {
	RunClusterCleanup(ctx, pool, mtls.ClusterID())
}
func RunClusterCleanup(ctx context.Context, pool *pgxpool.Pool, cluster string) {
	if pool == nil {
		return
	}
	t := time.NewTicker(AnomalyCleanupInterval)
	defer t.Stop()
	slog.Info("cleanup_worker_started", "component", "anomaly-detector/cleanup", "active_ttl", AnomalyEventTTL, "silent_ttl", AnomalySilentTTL, "honeypot_probe_ttl", HoneypotProbeTTL, "sweep", AnomalyCleanupInterval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cctx, cancel := context.WithTimeout(ctx, anomalyCleanupOpTimeout)
			sweepAnomalyEvents(cctx, pool, cluster)
			cancel()
		}
	}
}

func sweepAnomalyEvents(ctx context.Context, pool *pgxpool.Pool, cluster string) {
	active, err := pool.Exec(ctx,
		`DELETE FROM anomaly_events
		 WHERE cluster_id = $1 AND kind <> $3 AND silenced_at IS NULL AND ts < NOW() - $2::interval`,
		cluster,
		fmt.Sprintf("%d milliseconds", AnomalyEventTTL.Milliseconds()),
		honeypotProbeKind,
	)
	if err != nil {
		slog.Error("cleanup_active_sweep_failed", "component", "anomaly-detector/cleanup", "error", err)
	} else if n := active.RowsAffected(); n > 0 {
		slog.Info("cleanup_active_deleted", "component", "anomaly-detector/cleanup", "deleted", n, "ttl", AnomalyEventTTL)
	}

	silent, err := pool.Exec(ctx,
		`DELETE FROM anomaly_events
		 WHERE cluster_id = $1 AND kind <> $3 AND silenced_at IS NOT NULL AND silenced_at < NOW() - $2::interval`,
		cluster,
		fmt.Sprintf("%d milliseconds", AnomalySilentTTL.Milliseconds()),
		honeypotProbeKind,
	)
	if err != nil {
		slog.Error("cleanup_silenced_sweep_failed", "component", "anomaly-detector/cleanup", "error", err)
	} else if n := silent.RowsAffected(); n > 0 {
		slog.Info("cleanup_silenced_deleted", "component", "anomaly-detector/cleanup", "deleted", n, "ttl", AnomalySilentTTL)
	}

	probes, err := pool.Exec(ctx,
		`DELETE FROM anomaly_events
		 WHERE cluster_id = $1 AND kind = $3 AND ts < NOW() - $2::interval`,
		cluster,
		fmt.Sprintf("%d milliseconds", HoneypotProbeTTL.Milliseconds()),
		honeypotProbeKind,
	)
	if err != nil {
		slog.Error("cleanup_honeypot_sweep_failed", "component", "anomaly-detector/cleanup", "error", err)
	} else if n := probes.RowsAffected(); n > 0 {
		slog.Info("cleanup_honeypot_deleted", "component", "anomaly-detector/cleanup", "deleted", n, "ttl", HoneypotProbeTTL)
	}
}
