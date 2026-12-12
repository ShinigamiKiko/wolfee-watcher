package consumer

import (
	"github.com/twmb/franz-go/pkg/kgo"
	"testing"
	"time"
)

func TestClearStopsAnomalyReplay(t *testing.T) {
	ctx, pool := testDB(t)
	c := testConsumer()
	defer c.recon.Stop()
	c.pool = pool
	c.cluster = "clear-demo"
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := pool.Exec(ctx, `INSERT INTO public.forensic_clear_cutoffs VALUES ($1,'ns','demo','uid:old',$2),($1,'ns','demo','container:c1',$2)`, c.cluster, now); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, "DELETE FROM public.forensic_clear_cutoffs WHERE cluster_id=$1", c.cluster)
	for _, uid := range []string{"old", ""} {
		a := AnomalyEvent{Ts: now, PodUID: uid, SrcNamespace: "ns", SrcPod: "demo", ContainerID: "c1", Kind: KindUnexpectedBinary}
		if saved, err := c.emitGrouped(ctx, &a, &kgo.Record{}); err != nil || saved {
			t.Fatalf("grouped replay %v %v", saved, err)
		}
		if saved, err := c.emit(ctx, &a, &kgo.Record{}); err != nil || saved {
			t.Fatalf("single replay %v %v", saved, err)
		}
	}
}
