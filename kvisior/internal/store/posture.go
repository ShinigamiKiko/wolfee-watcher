package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

const PostureFindingsMax = 5000

var ErrPostureUnavailable = errors.New("store: posture findings need schema 0018")

type PostureState struct {
	Findings    json.RawMessage `json:"findings"`
	Count       int             `json:"count"`
	EvaluatedAt *time.Time      `json:"evaluatedAt"`
	Stale       bool            `json:"stale,omitempty"`
	Disabled    bool            `json:"disabled,omitempty"`
}

func (s *Store) postureReady(ctx context.Context) (bool, error) {
	return s.tableReady(ctx, s.pool, "posture_findings")
}

func (c *Scoped) SavePosture(ctx context.Context, vtype string, evaluatedAt time.Time, count int, findings json.RawMessage) error {
	if ready, err := c.s.postureReady(ctx); err != nil || !ready {
		return err
	}
	_, err := c.s.pool.Exec(ctx,
		`INSERT INTO posture_findings (cluster_id, vtype, evaluated_at, count, findings)
		 SELECT $1, $2, $3, $4, $5
         WHERE EXISTS (SELECT 1 FROM runtime_policies WHERE enabled AND lower(det_type)=$2)
           AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements($5::jsonb) f
                 WHERE NOT EXISTS (SELECT 1 FROM runtime_policies p
                    WHERE p.enabled AND lower(p.det_type)=$2 AND p.id=f->>'_policyId'))
		 ON CONFLICT (cluster_id, vtype) DO UPDATE
		   SET evaluated_at = EXCLUDED.evaluated_at, count = EXCLUDED.count,
		       findings = CASE WHEN posture_findings.findings IS DISTINCT FROM EXCLUDED.findings
		                       THEN EXCLUDED.findings ELSE posture_findings.findings END
		 WHERE posture_findings.evaluated_at <= EXCLUDED.evaluated_at`,
		c.id, vtype, evaluatedAt, count, findings)
	return err
}

func (c *Scoped) Posture(ctx context.Context, vtype string) (PostureState, error) {
	out := PostureState{Findings: json.RawMessage(`[]`)}
	if ready, err := c.s.postureReady(ctx); err != nil {
		return out, err
	} else if !ready {
		return out, ErrPostureUnavailable
	}
	// Never serve findings belonging to a removed policy while the next
	// evaluation is pending. A disabled type has no active result to fetch.
	err := c.s.pool.QueryRow(ctx, `WITH enabled AS (
        SELECT id,updated_at FROM runtime_policies WHERE enabled AND lower(det_type)=$2
     ), status AS (
        SELECT count(*)=0 AS disabled,max(updated_at) AS changed FROM enabled
     )
     SELECT s.disabled, COALESCE(p.findings,'[]'::jsonb),COALESCE(p.count,0),p.evaluated_at,
       NOT s.disabled AND (p.evaluated_at IS NULL OR p.evaluated_at<s.changed OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(p.findings) f
        WHERE NOT EXISTS (SELECT 1 FROM enabled e WHERE e.id=f->>'_policyId')))
     FROM status s LEFT JOIN posture_findings p ON NOT s.disabled AND p.cluster_id=$1 AND p.vtype=$2`,
		c.id, vtype).Scan(&out.Disabled, &out.Findings, &out.Count, &out.EvaluatedAt, &out.Stale)
	if err != nil {
		return out, err
	}
	return out, nil
}

func (c *Scoped) ViolationFirstSeen(ctx context.Context, fingerprints []string) (map[string]time.Time, error) {
	out := make(map[string]time.Time, len(fingerprints))
	if len(fingerprints) == 0 {
		return out, nil
	}
	rows, err := c.s.pool.Query(ctx,
		`SELECT fingerprint, ts FROM kvisior_violations WHERE cluster_id = $1 AND fingerprint = ANY($2)`,
		c.id, fingerprints)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var fp string
		var ts time.Time
		if err := rows.Scan(&fp, &ts); err != nil {
			return nil, err
		}
		out[fp] = ts
	}
	return out, rows.Err()
}
