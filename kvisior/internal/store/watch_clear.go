package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// Record per-instance replay boundaries in the existing watch settings.
// Historical calls stay in Kafka; clearing a pod should survive a hub restart.
func (c *Scoped) recordWatchClear(ctx context.Context, tx pgx.Tx, ns, pod, uid, containerID string) error {
	var raw string
	var at time.Time
	err := tx.QueryRow(ctx, `SELECT syscalls,clock_timestamp() FROM pod_syscall_watches WHERE cluster_id=$1 AND pod_key=$2 FOR UPDATE`, c.id, ns+"/"+pod).Scan(&raw, &at)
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
	if uid != "" {
		cutoffs["uid:"+uid] = at
	}
	if containerID != "" {
		cutoffs["container:"+containerID] = at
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
