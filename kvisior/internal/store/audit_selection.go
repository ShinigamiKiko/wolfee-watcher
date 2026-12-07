package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/wolfee-watcher/pkg/auditrules"
)

// AuditSelection is the Policy Management scope for one received batch.
// Audit logs rules classify events only after this scope admits them.
type AuditSelection []auditPolicy

type auditPolicy struct {
	Namespace  string    `json:"namespace"`
	Checks     []string  `json:"auditChecks"`
	ActiveFrom time.Time `json:"-"`
}

func (c *Scoped) AuditSelection(ctx context.Context) (AuditSelection, error) {
	rows, err := c.db().Query(ctx, `SELECT data,updated_at FROM runtime_policies WHERE enabled AND det_type='Audit'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var policies AuditSelection
	for rows.Next() {
		var raw []byte
		var updated time.Time
		if err := rows.Scan(&raw, &updated); err != nil {
			return nil, err
		}
		var policy auditPolicy
		if err := json.Unmarshal(raw, &policy); err != nil {
			return nil, err
		}
		policy.ActiveFrom = updated
		policies = append(policies, policy)
	}
	return policies, rows.Err()
}

func (policies AuditSelection) Includes(ev *auditrules.Event) bool {
	for _, p := range policies {
		if p.Namespace != "" && ev.Namespace != p.Namespace || !ev.Timestamp.IsZero() && ev.Timestamp.Before(p.ActiveFrom) {
			continue
		}
		for _, id := range p.Checks {
			check, ok := auditrules.LookupBuiltin(id)
			if ok && ev.Kind == check.Kind && (check.Resource == "" || ev.Resource == check.Resource) {
				return true
			}
		}
	}
	return false
}
