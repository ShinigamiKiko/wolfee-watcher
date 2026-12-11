package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

type AnomalySummary struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Count     int64  `json:"count"`
}

func (s *Store) AnomalySummaries(ctx context.Context) ([]AnomalySummary, error) {
	rows, err := s.pool.Query(ctx, `SELECT src_namespace,src_pod,count(*)
		FROM anomaly_events
		WHERE ts >= now() - interval '24 hours' AND silenced_at IS NULL AND coalesce(src_namespace,'')<>'' AND coalesce(src_pod,'')<>''
		GROUP BY 1,2 ORDER BY 1,2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AnomalySummary{}
	for rows.Next() {
		var item AnomalySummary
		if err := rows.Scan(&item.Namespace, &item.Pod, &item.Count); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) AnomalyHistory(ctx context.Context, ns, pod string, from time.Time, before int64, limit int) ([]json.RawMessage, int64, error) {
	if ns == "" || pod == "" || before < 0 || limit < 1 || limit > 200 {
		return nil, 0, fmt.Errorf("invalid anomaly history filter")
	}
	if from.IsZero() {
		from = time.Now().Add(-24 * time.Hour)
	}
	rows, err := s.pool.Query(ctx, `SELECT id,data FROM anomaly_events
		WHERE silenced_at IS NULL AND src_namespace=$1 AND src_pod=$2 AND ts >= $3
		AND ($4::bigint=0 OR id<$4)
		ORDER BY id DESC LIMIT $5`, ns, pod, from, before, limit+1)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []json.RawMessage{}
	var lastID int64
	var next int64
	for rows.Next() {
		var id int64
		var raw json.RawMessage
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, 0, err
		}
		if len(items) == limit {
			next = lastID
			break
		}
		items = append(items, raw)
		lastID = id
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, next, nil
}
