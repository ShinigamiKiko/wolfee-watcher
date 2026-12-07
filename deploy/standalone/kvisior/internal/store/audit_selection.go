package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/wolfee-watcher/kvisior/internal/rules"
)

// Read once per delivery batch so all replicas see committed policy changes.
func (s *Store) ActiveAuditMatcher(ctx context.Context) (*rules.AuditMatcher, error) {
	if s == nil {
		return nil, fmt.Errorf("policy storage unavailable")
	}
	rows, err := s.pool.Query(ctx, `SELECT data, COALESCE(active_from,updated_at) FROM runtime_policies WHERE enabled AND det_type='Audit' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var active []rules.AuditRule
	for rows.Next() {
		var rule rules.AuditRule
		var raw []byte
		if err := rows.Scan(&raw, &rule.ActiveFrom); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &rule); err != nil {
			return nil, err
		}
		active = append(active, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	m := rules.NewAuditMatcher()
	m.Replace(active)
	return m, nil
}
