package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

type AuditHistoryFilter struct {
	BeforeID                                  int64
	From, To                                  *time.Time
	Action, User, Resource, Namespace, Client string
	Limit                                     int
}

// AuditHistory pages by the durable, commit-ordered audit ID. New records do
// not shift earlier pages and rows with the same timestamp remain distinct.
func (s *Store) AuditHistory(ctx context.Context, f AuditHistoryFilter) ([]json.RawMessage, int64, error) {
	if f.BeforeID < 0 || f.Limit < 1 || f.Limit > 200 {
		return nil, 0, fmt.Errorf("invalid audit history pagination")
	}
	rows, err := s.pool.Query(ctx, `SELECT id,data FROM audit_events
		WHERE ($1::bigint=0 OR id<$1)
		AND ($2::timestamptz IS NULL OR ts >= $2)
		AND ($3::timestamptz IS NULL OR ts < $3)
		AND ($4::text='' OR lower(kind)=lower($4))
		AND ($5::text='' OR position(lower($5) in lower(coalesce("user",'')))>0)
		AND ($6::text='' OR position(lower($6) in lower(coalesce(resource,'')))>0)
		AND ($7::text='' OR position(lower($7) in lower(coalesce(ns,'')))>0)
		AND ($8::text='' OR position(lower($8) in lower(coalesce(data->>'userAgent','')))>0)
		ORDER BY id DESC LIMIT $9`, f.BeforeID, f.From, f.To, f.Action, f.User, f.Resource, f.Namespace, f.Client, f.Limit+1)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]json.RawMessage, 0, f.Limit)
	var lastID int64
	more := false
	for rows.Next() {
		var id int64
		var raw json.RawMessage
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, 0, err
		}
		if len(out) == f.Limit {
			more = true
			break
		}
		out = append(out, raw)
		lastID = id
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if !more {
		lastID = 0
	}
	return out, lastID, nil
}
