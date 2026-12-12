package runtimepolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func Load(ctx context.Context, pool *pgxpool.Pool) ([]Rule, error) {
	if pool == nil {
		return nil, fmt.Errorf("policy storage unavailable")
	}
	rows, err := pool.Query(ctx, `SELECT id,data, COALESCE(active_from,updated_at) FROM runtime_policies
		WHERE enabled AND COALESCE(det_type,'') IN ('','Runtime','Syscall','Binary','LSM','Tracepoint') ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		var rule Rule
		var raw []byte
		var id string
		if err := rows.Scan(&id, &raw, &rule.ActiveFrom); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &rule); err != nil {
			slog.Error("invalid_runtime_policy", "id", id, "error", err)
			continue
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

// FirstMatch checks the original sensor record before storing a derived detection.
func FirstMatch(ctx context.Context, pool *pgxpool.Pool, raw []byte) (string, error) {
	return FirstMatchAt(ctx, pool, raw, time.Time{})
}

func FirstMatchAt(ctx context.Context, pool *pgxpool.Pool, raw []byte, fallback time.Time) (string, error) {
	var event map[string]any
	if err := json.Unmarshal(raw, &event); err != nil {
		return "", err
	}
	active, err := Load(ctx, pool)
	if err != nil {
		return "", err
	}
	matcher := New()
	matcher.Replace(active)
	for _, hit := range matcher.MatchAt(event, fallback) {
		return hit.RuleID, nil
	}
	return "", nil
}
