package baseline

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func extEgress(dep, dstIP string, port uint32) ConnIndicator {
	return ConnIndicator{
		SrcEntity: Entity{ID: "prod/" + dep, Type: EntityDeployment, Name: dep},
		DstEntity: ExternalEntity(dstIP),
		DstPort:   port,
		Protocol:  TCP,
		FlowTS:    time.Now(),
	}
}

func TestExternalEgressKnownAfterLock(t *testing.T) {
	s := New(context.Background(), nil, time.Hour)
	ctx := context.Background()

	if got := s.ProcessFlowUpdate(ctx, extEgress("web", "203.0.113.7", 443)); got != ResultObserving {
		t.Fatalf("learn: got %v, want observing", got)
	}

	s.LockBaseline("prod", "web")

	if got := s.ProcessFlowUpdate(ctx, extEgress("web", "203.0.113.7", 443)); got != ResultKnown {
		t.Fatalf("learned flow after lock: got %v, want known", got)
	}
	if got := s.ProcessFlowUpdate(ctx, extEgress("web", "198.51.100.9", 443)); got != ResultAnomaly {
		t.Fatalf("unseen destination after lock: got %v, want anomaly", got)
	}
}

func TestUserLockEnforcesBeforeObservationEnds(t *testing.T) {
	s := New(context.Background(), nil, 24*time.Hour)
	ctx := context.Background()

	s.ProcessFlowUpdate(ctx, extEgress("api", "203.0.113.7", 443))
	s.LockBaseline("prod", "api")

	if got := s.ProcessFlowUpdate(ctx, extEgress("api", "198.51.100.9", 443)); got != ResultAnomaly {
		t.Fatalf("unseen destination after early lock: got %v, want anomaly", got)
	}
}

func TestDirtyBaselineSurvivesFailedFlush(t *testing.T) {
	ctx := context.Background()
	// A cancelled flush must retain the key even when no further mutation occurs.
	pool, err := pgxpool.New(ctx, "host=/tmp/anomaly-test-unused")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store := New(ctx, nil, time.Hour)
	store.pool = pool
	store.baselines["ns/api"] = &BaselineInfo{Namespace: "ns", DeploymentName: "api", UserLocked: true}
	store.dirty["ns/api"] = struct{}{}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	store.flushDirty(cancelled)
	if _, ok := store.dirty["ns/api"]; !ok {
		t.Fatal("failed baseline was discarded")
	}
	select {
	case <-store.notify:
	default:
		t.Fatal("retry not scheduled")
	}
}
