package hub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// TS and ID are the database sort keys, independent of the original event JSON.
type HistoryCursor struct {
	TS time.Time
	ID string
}

func ParseHistoryCursor(s string) (*HistoryCursor, error) {
	if s == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	var cur HistoryCursor
	if err != nil || len(raw) > 1024 || json.Unmarshal(raw, &cur) != nil || cur.TS.IsZero() || cur.ID == "" {
		return nil, errors.New("invalid before cursor")
	}
	return &cur, nil
}
func (c HistoryCursor) encode() string {
	raw, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (h *Hub) WindowPage(ctx context.Context, hours int, limit int64, ns, pod, container string, before *HistoryCursor, includeSource bool) ([][]byte, bool, string, error) {
	if h.pool == nil {
		if before != nil {
			return nil, false, "", errors.New("database history unavailable")
		}
		data, more, err := h.GetWindowHistory(ctx, hours, limit, ns, pod, container)
		if !includeSource && err == nil {
			for i, raw := range data {
				var event map[string]json.RawMessage
				if json.Unmarshal(raw, &event) == nil && event["source"] != nil {
					delete(event, "source")
					if data[i], err = json.Marshal(event); err != nil {
						return nil, false, "", err
					}
				}
			}
		}
		return data, more, "", err
	}
	if hours <= 0 {
		hours = 6
	}
	cutoff := time.Now().Add(-time.Duration(min(hours, 24)) * time.Hour)
	var t *time.Time
	var id string
	if before != nil {
		t = &before.TS
		id = before.ID
	}
	rows, err := h.pool.Query(ctx, `SELECT ts,event_id,CASE WHEN $8 THEN data ELSE data-'source' END FROM runtime_events
  WHERE ts >= $1 AND ($2='' OR namespace=$2) AND ($3='' OR pod=$3)
   AND ($4='' OR data->>'container'=$4) AND ($5::timestamptz IS NULL OR (ts,event_id)<($5,$6))
  ORDER BY ts DESC,event_id DESC LIMIT $7`, cutoff, ns, pod, container, t, id, limit+1, includeSource)
	if err != nil {
		return nil, false, "", err
	}
	defer rows.Close()
	var out [][]byte
	var last HistoryCursor
	var next string
	for rows.Next() {
		if int64(len(out)) == limit {
			next = last.encode()
			break
		}
		var data []byte
		if err := rows.Scan(&last.TS, &last.ID, &data); err != nil {
			return nil, false, "", err
		}
		out = append(out, data)
	}
	slices.Reverse(out)
	return out, next != "", next, rows.Err()
}
