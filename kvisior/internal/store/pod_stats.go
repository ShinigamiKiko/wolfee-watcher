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
	rows, err := c.s.pool.Query(ctx, `SELECT date_bin(interval '5 minutes', ts, $3::timestamptz), coalesce(syscall,''),
 coalesce(data->>'execpath',''),coalesce(data->>'process',''),coalesce(data->>'container',''),sum(coalesce((data->>'repeatCount')::bigint,1))::bigint
 FROM binary_exec_events WHERE ns=$1 AND pod=$2 AND cluster_id=$5 AND (($4::text IS NULL AND $6='') OR (NULLIF($4,'') IS NOT NULL AND pod_uid=$4) OR (pod_uid='' AND $6<>'' AND coalesce(nullif(data->>'containerId',''),container)=$6) OR ($4::text IS NULL AND $6<>'' AND coalesce(nullif(data->>'containerId',''),container)=$6)) AND ts >= $3 AND ts<=now()
 GROUP BY 1,2,3,4,5 ORDER BY 1`, ns, pod, from, uid, c.id, containerID)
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
