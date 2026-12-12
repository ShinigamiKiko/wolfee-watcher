// Package engine runs anomaly detection in the database-owning hub.
package engine

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/anomaly-detector/internal/baseline"
	"github.com/wolfee-watcher/anomaly-detector/internal/broadcast"
	"github.com/wolfee-watcher/anomaly-detector/internal/checker"
	"github.com/wolfee-watcher/anomaly-detector/internal/consumer"
	"github.com/wolfee-watcher/anomaly-detector/internal/enricher"
	"github.com/wolfee-watcher/anomaly-detector/internal/integrations"
	"github.com/wolfee-watcher/anomaly-detector/internal/recon"
	"github.com/wolfee-watcher/anomaly-detector/internal/server"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"log/slog"
	"net"
	"net/http"
	"time"
)

type detector struct {
	http.Handler
	consumer *consumer.Consumer
}

func (d *detector) DeliveryHealth() (bool, map[string]any) {
	return d.consumer.DeliveryHealth()
}

// RunCleanup belongs to the owner of the shared database, not to an individual
// Kubernetes connection. This also covers retired and unreachable clusters.
func RunCleanup(ctx context.Context, pool *pgxpool.Pool) {
	baseline.RunGlobalCleanup(ctx, pool)
}

func Start(ctx context.Context, cluster string, brokers []string, topic string, dial func(context.Context, string, string) (net.Conn, error), metadata *rest.Config, pool *pgxpool.Pool, publish func(string, []byte)) (http.Handler, error) {
	k8s, err := kubernetes.NewForConfig(metadata)
	if err != nil {
		return nil, err
	}
	state := baseline.NewForCluster(ctx, pool, 24*time.Hour, cluster)
	if err = state.Load(ctx); err != nil {
		return nil, fmt.Errorf("load baselines: %w", err)
	}
	integ := integrations.NewStore(pool)
	if err = integ.Load(ctx); err != nil {
		return nil, err
	}
	enr := enricher.New(k8s)
	chk := checker.New(k8s)
	factory := informers.NewSharedInformerFactory(k8s, 0)
	enr.UseInformers(factory)
	chk.UseInformer(factory.Networking().V1().NetworkPolicies())
	factory.Start(ctx.Done())
	broadcaster := broadcast.NewWithPublisher(publish)
	cons := consumer.NewForCluster(ctx, brokers, topic, pool, state, chk, enr, broadcaster, cluster, dial)
	rec := recon.New()
	srv := server.New(ctx, "", pool, state, cons, rec, broadcaster, integ, integrations.NewManager(integ))
	go func() {
		defer rec.Stop()
		defer cons.Close()
		for _, ok := range factory.WaitForCacheSync(ctx.Done()) {
			if !ok {
				return
			}
		}
		enr.StartBackgroundRefresh(ctx)
		slog.Info("hub_anomaly_consumer_ready", "cluster", cluster)
		if err := cons.Run(ctx); err != nil && ctx.Err() == nil {
			slog.Error("hub_anomaly_consumer_stopped", "cluster", cluster, "error", err)
		}
	}()
	return &detector{Handler: srv.Handler(), consumer: cons}, nil
}
