package consumer

import (
	"context"
	"github.com/jackc/pgx/v5"
)

// A Clear serializes with runtime writes using the same pod key in the hub.
// The second statement sees the committed cutoff if Clear held the lock first.
func (a *AnomalyEvent) clearedBeforeWrite(ctx context.Context, tx pgx.Tx, cluster string) (bool, error) {
	if a.SrcNamespace == "" || a.SrcPod == "" || (a.PodUID == "" && a.ContainerID == "") {
		return false, nil
	}
	identity := "uid:" + a.PodUID
	if a.PodUID == "" {
		identity = "container:" + a.ContainerID
	}
	lock := "forensic-clear:" + cluster + ":" + a.SrcNamespace + "/" + a.SrcPod
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))`, lock); err != nil {
		return false, err
	}
	var cleared bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.forensic_clear_cutoffs
 WHERE cluster_id=$1 AND ns=$2 AND pod=$3 AND identity_key=$4 AND cleared_at >= $5)`, cluster, a.SrcNamespace, a.SrcPod, identity, a.Ts).Scan(&cleared)
	return cleared, err
}
