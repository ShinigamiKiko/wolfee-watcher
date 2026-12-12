package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// A pod without an active Watch still has persisted execution history.
// Record both boundaries atomically, before the delete releases the pod lock.
func (c *Scoped) recordWatchClear(ctx context.Context, tx pgx.Tx, ns, pod, uid string, containerIDs []string, at time.Time) error {
	keys := make([]string, 0, len(containerIDs)+1)
	if uid != "" {
		keys = append(keys, "uid:"+uid)
	}
	for _, id := range containerIDs {
		keys = append(keys, "container:"+id)
	}
	_, err := tx.Exec(ctx, `INSERT INTO public.forensic_clear_cutoffs (cluster_id,ns,pod,identity_key,cleared_at)
 SELECT $1,$2,$3,identity_key,$5 FROM unnest($4::text[]) AS ids(identity_key)
 ON CONFLICT(cluster_id,ns,pod,identity_key) DO UPDATE SET cleared_at=GREATEST(forensic_clear_cutoffs.cleared_at,EXCLUDED.cleared_at)`, c.id, ns, pod, keys, at)
	if err != nil {
		return err
	}
	var raw string
	err = tx.QueryRow(ctx, `SELECT syscalls FROM pod_syscall_watches WHERE cluster_id=$1 AND pod_key=$2 FOR UPDATE`, c.id, ns+"/"+pod).Scan(&raw)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	var data map[string]json.RawMessage
	if len(raw) > 0 && raw[0] == '[' {
		data = map[string]json.RawMessage{"syscalls": json.RawMessage(raw)}
	} else if err := json.Unmarshal([]byte(raw), &data); err != nil {
		return err
	}
	if data == nil {
		data = make(map[string]json.RawMessage)
	}
	cutoffs := map[string]time.Time{}
	if prev := data["cleared_at"]; len(prev) > 0 {
		if err := json.Unmarshal(prev, &cutoffs); err != nil {
			return err
		}
	}
	for key, ts := range cutoffs {
		if ts.Before(at.Add(-24 * time.Hour)) {
			delete(cutoffs, key)
		}
	}
	if cutoffs == nil {
		cutoffs = make(map[string]time.Time)
	}
	for _, key := range keys {
		if cutoffs[key].Before(at) {
			cutoffs[key] = at
		}
	}
	data["cleared_at"], err = json.Marshal(cutoffs)
	if err != nil {
		return err
	}
	updated, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE pod_syscall_watches SET syscalls=$3 WHERE cluster_id=$1 AND pod_key=$2`, c.id, ns+"/"+pod, string(updated))
	return err
}
