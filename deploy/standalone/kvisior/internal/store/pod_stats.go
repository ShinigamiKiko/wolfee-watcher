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

func (s *Store) PodStats(ctx context.Context, ns, pod string, from time.Time, uid *string) ([]PodActivity, error) {
	rows, err := s.pool.Query(ctx, `SELECT date_bin(interval '5 minutes', ts, $3::timestamptz), coalesce(syscall,''),
 coalesce(data->>'execpath',''),coalesce(data->>'process',''),coalesce(data->>'container',''),count(*)
 FROM runtime_events WHERE namespace=$1 AND pod=$2 AND ($4::text IS NULL OR coalesce(pod_uid,'')=$4) AND ts >= $3 AND ts<=now()
 GROUP BY 1,2,3,4,5 ORDER BY 1`, ns, pod, from, uid)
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
