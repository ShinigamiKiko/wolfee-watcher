package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

type ForensicSummary struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	PodUID    string `json:"podUID"`
	Count     int64  `json:"count"`
}

type ForensicEventFilter struct {
	Namespace string
	Pod       string
	PodUID    *string
	Syscalls  []string
	From      time.Time
	Cursor    string
	Limit     int
}

type forensicCursor struct {
	Time time.Time `json:"t"`
	ID   string    `json:"i"`
}

func (s *Store) ForensicSummaries(ctx context.Context) ([]ForensicSummary, error) {
	rows, err := s.pool.Query(ctx, `SELECT namespace, pod, coalesce(pod_uid,''), count(*) FILTER (WHERE syscall IN ('execve','execveat'))
		FROM runtime_events WHERE ts >= now() - interval '24 hours'
		AND coalesce(namespace,'') <> '' AND coalesce(pod,'') <> ''
		GROUP BY 1,2,3 ORDER BY 1,2,3`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ForensicSummary{}
	for rows.Next() {
		var item ForensicSummary
		if err := rows.Scan(&item.Namespace, &item.Pod, &item.PodUID, &item.Count); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ForensicEvents keeps the original API for callers that use the fixed 24-hour window.
func (s *Store) ForensicEvents(ctx context.Context, ns, pod string, podUID *string, syscalls []string, cursor string, limit int) ([]json.RawMessage, string, error) {
	return s.ForensicEventsFiltered(ctx, ForensicEventFilter{
		Namespace: ns, Pod: pod, PodUID: podUID, Syscalls: syscalls,
		From: time.Now().Add(-24 * time.Hour), Cursor: cursor, Limit: limit,
	})
}

func forensicEventsQuery(filter ForensicEventFilter, before forensicCursor) (string, []any) {
	query := `SELECT event_id,ts,data FROM runtime_events
		WHERE namespace=$1 AND pod=$2 AND ts >= $3
		AND ($4::text[] IS NULL OR syscall=ANY($4::text[])) AND (ts,event_id)<($5,$6)`
	args := []any{filter.Namespace, filter.Pod, filter.From, filter.Syscalls, before.Time, before.ID}
	if filter.PodUID != nil {
		if *filter.PodUID == "" {
			query += ` AND coalesce(pod_uid,'')=$7`
		} else {
			query += ` AND pod_uid=$7`
		}
		args = append(args, *filter.PodUID)
	}
	args = append(args, filter.Limit+1)
	query += fmt.Sprintf(` ORDER BY ts DESC,event_id DESC LIMIT $%d`, len(args))
	return query, args
}

// ForensicEventsFiltered uses a stable keyset cursor so equal timestamps are not lost.
func (s *Store) ForensicEventsFiltered(ctx context.Context, filter ForensicEventFilter) ([]json.RawMessage, string, error) {
	if filter.Limit < 1 || filter.Limit > 500 {
		return nil, "", fmt.Errorf("invalid limit")
	}
	if filter.From.IsZero() {
		filter.From = time.Now().Add(-24 * time.Hour)
	}
	var before forensicCursor
	if filter.Cursor != "" {
		b, err := base64.RawURLEncoding.DecodeString(filter.Cursor)
		if err != nil {
			return nil, "", fmt.Errorf("invalid cursor")
		}
		if err := json.Unmarshal(b, &before); err != nil || before.Time.IsZero() || before.ID == "" {
			return nil, "", fmt.Errorf("invalid cursor")
		}
	} else {
		before.Time = time.Now().Add(24 * time.Hour)
		before.ID = "\uffff"
	}
	query, args := forensicEventsQuery(filter, before)
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	items := []json.RawMessage{}
	var last forensicCursor
	hasMore := false
	for rows.Next() {
		var id string
		var ts time.Time
		var data json.RawMessage
		if err := rows.Scan(&id, &ts, &data); err != nil {
			return nil, "", err
		}
		if len(items) == filter.Limit {
			hasMore = true
			break
		}
		items = append(items, data)
		last = forensicCursor{Time: ts, ID: id}
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if hasMore {
		b, _ := json.Marshal(last)
		next = base64.RawURLEncoding.EncodeToString(b)
	}
	return items, next, nil
}
