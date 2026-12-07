package store

import (
	"context"
	"encoding/json"
	"net"
	"time"

	"github.com/wolfee-watcher/pkg/auditrules"
)

// AuditSelection is the Policy Management scope for one received batch.
// An explicitly configured read rule may also select events matching its full predicate.
type AuditSelection []auditPolicy

type auditPolicy struct {
	reads      *auditrules.Matcher
	cluster    string
	proxies    []*net.IPNet
	Namespace  string    `json:"namespace"`
	Checks     []string  `json:"auditChecks"`
	ActiveFrom time.Time `json:"-"`
}

func (c *Scoped) AuditSelection(ctx context.Context) (AuditSelection, error) {
	rows, err := c.db().Query(ctx, `SELECT data, COALESCE(active_from,updated_at) FROM runtime_policies WHERE enabled AND det_type='Audit'`)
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
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	// A user-defined read rule can express resources and identities that have
	// no corresponding built-in collection check. Preserve its full predicate.
	custom, err := c.db().Query(ctx, `SELECT `+auditSelectionRuleColumns+` FROM audit_rules WHERE origin='custom' AND (enabled OR alert) AND spec->'kinds' ?| array['get','list']`)
	if err != nil {
		return nil, err
	}
	var rules []auditrules.Rule
	for custom.Next() {
		rule, err := scanAuditRule(custom)
		if err != nil {
			custom.Close()
			return nil, err
		}
		rules = append(rules, rule)
	}
	custom.Close()
	if err := custom.Err(); err != nil {
		return nil, err
	}
	if len(rules) > 0 {
		settings, err := c.AuditTrustedProxies(ctx)
		if err != nil {
			return nil, err
		}
		p := auditPolicy{reads: auditrules.NewMatcher(), cluster: c.id}
		if settings.HeadersSanitized {
			p.proxies, err = auditrules.ParseProxies(settings.Proxies)
			if err != nil {
				return nil, err
			}
		}
		p.reads.Replace(rules)
		policies = append(policies, p)
	}
	return policies, nil
}

func (policies AuditSelection) Includes(ev *auditrules.Event) bool {
	for _, p := range policies {
		if p.Namespace != "" && ev.Namespace != p.Namespace || !ev.Timestamp.IsZero() && ev.Timestamp.Before(p.ActiveFrom) {
			continue
		}
		if p.reads != nil && (ev.Kind == auditrules.KindGet || ev.Kind == auditrules.KindList) {
			normalized := *ev
			normalized.ClientIP = auditrules.ClientIP(ev.SourceIPs, p.proxies)
			for _, r := range p.reads.Match(p.cluster, &normalized, false) {
				if ev.Timestamp.IsZero() || !ev.Timestamp.Before(r.UpdatedAt) {
					return true
				}
			}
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
