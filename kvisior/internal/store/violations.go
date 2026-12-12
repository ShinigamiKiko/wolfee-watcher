package store

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/wolfee-watcher/pkg/alerts/runtimepolicy"
)

func (c *Scoped) WriteViolationChecked(ctx context.Context, vtype, ruleID, ruleName, sev, ns, pod, fingerprint string, data json.RawMessage) error {
	var fields map[string]any
	_ = json.Unmarshal(data, &fields)
	_, err := c.WriteViolationAt(ctx, vtype, ruleID, ruleName, sev, ns, pod, fingerprint, data, runtimepolicy.EventTime(fields, time.Time{}))
	return err
}

// WriteViolationAt advances the displayed version in event-time order. Returning
// false also suppresses the matching SSE notification on a replay. PostgreSQL
// stores microseconds, so use the source ID for deterministic ties.
func (c *Scoped) WriteViolationAt(ctx context.Context, vtype, ruleID, ruleName, sev, ns, pod, fingerprint string, data json.RawMessage, stamp time.Time) (bool, error) {
	if stamp.IsZero() {
		stamp = time.Now()
	}
	tag, err := c.s.pool.Exec(ctx,
		`INSERT INTO kvisior_violations(cluster_id,vtype,rule_id,rule_name,sev,namespace,pod,fingerprint,data,ts,last_seen)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10)
		 ON CONFLICT (cluster_id,fingerprint) WHERE fingerprint != '' DO UPDATE SET
		    data      = EXCLUDED.data,
		    rule_id = EXCLUDED.rule_id, rule_name = EXCLUDED.rule_name,
            sev = EXCLUDED.sev, namespace=EXCLUDED.namespace, pod=EXCLUDED.pod,
            last_seen = EXCLUDED.last_seen,
		    state = CASE
		              WHEN kvisior_violations.state IN ('FP','ACK','DISMISSED')
		                   AND kvisior_violations.state_expires_at IS NOT NULL
		                   AND kvisior_violations.state_expires_at < NOW()
		              THEN 'ACTIVE'
		              ELSE kvisior_violations.state
		            END,
		    state_expires_at = CASE
		              WHEN kvisior_violations.state IN ('FP','ACK','DISMISSED')
		                   AND kvisior_violations.state_expires_at IS NOT NULL
		                   AND kvisior_violations.state_expires_at < NOW()
		              THEN NULL
		              ELSE kvisior_violations.state_expires_at
		            END
        WHERE (EXCLUDED.last_seen, COALESCE(EXCLUDED.data->>'event_id', EXCLUDED.data->>'eventId', EXCLUDED.data->>'id',''))
            > (kvisior_violations.last_seen, COALESCE(kvisior_violations.data->>'event_id',kvisior_violations.data->>'eventId',kvisior_violations.data->>'id',''))`,
		c.id, vtype, ruleID, ruleName, sev, ns, pod, fingerprint, data, stamp,
	)
	return tag.RowsAffected() > 0, err
}

// LatestViolations takes a single consistent window of recent rows. Updates to
// existing fingerprints keep their original ID but advance last_seen.
func (c *Scoped) LatestViolations(ctx context.Context, vtype, stateFilter string, limit int) ([]ViolationRow, error) {
	if limit <= 0 || limit > 20000 {
		limit = 20000
	}
	q := `SELECT id,ts,vtype,rule_id,rule_name,sev,namespace,pod,fingerprint,state,state_expires_at,0::bigint,last_seen,data FROM kvisior_violations WHERE cluster_id=$1 AND vtype=$3`
	args := []any{c.id, limit}
	if vtype == violationTypeAudit {
		q = `SELECT id,ts,'audit',rule_id,rule_name,sev,namespace,name,fingerprint,state,state_expires_at,hits,last_seen,data FROM audit_violations WHERE cluster_id=$1`
	} else {
		args = append(args, vtype)
	}
	rows, err := c.s.pool.Query(ctx, q+violationStateClause(stateFilter)+` ORDER BY last_seen DESC, id DESC LIMIT $2`, args...)
	if err != nil {
		return nil, err
	}
	out, err := scanViolations(rows)
	slices.Reverse(out)
	return out, err
}
