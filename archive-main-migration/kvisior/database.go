package main

import (
	"context"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/store"
	alertspkg "github.com/wolfee-watcher/pkg/alerts"
)

func openStore(ctx context.Context) (*pgxpool.Pool, *store.Store, error) {
	if h, err := strconv.Atoi(os.Getenv("KVISIOR_AUDIT_RETENTION_HOURS")); err == nil && h > 0 {
		store.SetAuditRetention(time.Duration(h) * time.Hour)
	}
	store.ConfigureAuditRetentionWriter(clusterctx.Mode() == "hub")

	dsn := os.Getenv("POSTGRES_DSN")
	if dsn == "" {
		slog.Info("postgres_disabled", "component", "kvisior/main", "reason", "POSTGRES_DSN not set")
		return nil, nil, nil
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, nil, err
	}
	initCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	st, err := store.NewFromPool(initCtx, pool)
	cancel()
	if err != nil {
		slog.Warn("postgres_unavailable", "component", "kvisior/main", "error", err)
		st = store.FromPool(pool)
		go startDatabaseServicesWhenReady(ctx, st, pool)
		return pool, st, nil
	}
	slog.Info("postgres_connected", "component", "kvisior/main")
	startDatabaseServices(ctx, st, pool)
	return pool, st, nil
}

func openControlPool(ctx context.Context, data *pgxpool.Pool) (*pgxpool.Pool, func()) {
	dsn := os.Getenv("POSTGRES_CONTROL_DSN")
	if dsn == "" {
		return data, func() {}
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		slog.Warn("control_plane_pool_failed", "component", "kvisior/main", "error", err)
		return data, func() {}
	}
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		slog.Warn("control_plane_unavailable", "component", "kvisior/main", "error", err)
	} else {
		slog.Info("control_plane_pool_ready", "component", "kvisior/main")
	}
	return pool, pool.Close
}

func startDatabaseServices(ctx context.Context, st *store.Store, pool *pgxpool.Pool) {
	regCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	if clusterctx.Hub() {
		slog.Info("local_cluster_skipped", "component", "kvisior/main")
	} else if err := st.EnsureCluster(regCtx, clusterctx.Local()); err != nil {
		slog.Error("local_cluster_register_failed", "component", "kvisior/main", "cluster", clusterctx.Local(), "error", err)
	}
	cancel()
	go st.RunAuditRetentionSync(ctx)
	go st.RunRetention(ctx)
	go alertspkg.RunCleanup(ctx, pool)
	go alertspkg.RunWebhookDelivery(ctx, pool)
}

func startDatabaseServicesWhenReady(ctx context.Context, st *store.Store, pool *pgxpool.Pool) {
	whenDatabaseReady(ctx, func(c context.Context) error {
		_, err := store.NewFromPool(c, pool)
		return err
	}, func() {
		slog.Info("background_jobs_started", "component", "kvisior/main")
		startDatabaseServices(ctx, st, pool)
	})
}

func whenDatabaseReady(ctx context.Context, ready func(context.Context) error, start func()) {
	for delay := time.Second; ; delay = min(2*delay, 30*time.Second) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		readyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := ready(readyCtx)
		cancel()
		if err == nil {
			start()
			return
		}
	}
}
