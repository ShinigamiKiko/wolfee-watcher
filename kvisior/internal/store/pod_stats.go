package store

import (
	"context"
	"time"
)

type PodActivity struct {
	TS        time.Time `json:"ts"`
	Syscall   string    `json:"syscall"`
	Execpath  string    `json:"execpath"`
	Process   string    `json:"process"`
	Container string    `json:"container"`
	Count     int64     `json:"count"`
}

func (c *Scoped) PodStats(ctx context.Context, ns, pod string, from time.Time, uid *string, containerID string) ([]PodActivity, error) {
	var identity string
	if uid != nil {
		identity = *uid
	}
	return c.PodStatsForInstance(ctx, ns, pod, from, identity, []string{containerID}, "")
}

func (c *Scoped) PodStatsForInstance(ctx context.Context, ns, pod string, from time.Time, uid string, containers []string, ip string) ([]PodActivity, error) {
	args := []any{ns, pod, from, c.id}
	match := PodHistoryPredicate(uid, containers, ip, &args)
	rows, err := c.s.pool.Query(ctx, `SELECT date_bin(interval '5 minutes', ts, $3::timestamptz), coalesce(syscall,''),
 coalesce(data->>'execpath',''),coalesce(data->>'process',''),coalesce(data->>'container',''),sum(coalesce((data->>'repeatCount')::bigint,1))::bigint
 FROM binary_exec_events WHERE ns=$1 AND pod=$2 AND cluster_id=$4 AND ts >= $3 AND `+runtimeHistoryWindow+` AND `+match+`
 GROUP BY 1,2,3,4,5 ORDER BY 1`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []PodActivity{}
	for rows.Next() {
		var row PodActivity
		if err := rows.Scan(&row.TS, &row.Syscall, &row.Execpath, &row.Process, &row.Container, &row.Count); err != nil {
			return nil, err
		}
		items = append(items, row)
	}
	return items, rows.Err()
}
