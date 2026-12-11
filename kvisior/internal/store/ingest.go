package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

type IncomingAlert struct {
	Timestamp   time.Time
	Source      string
	DetType     string
	RuleID      string
	RuleName    string
	Severity    string
	Namespace   string
	Target      string
	Syscall     string
	Detail      string
	Fingerprint string
	Data        json.RawMessage
}

// Push alerts carry the policy identifier assigned by the detecting service.
func (c *Scoped) InsertPolicyAlerts(ctx context.Context, alerts []IncomingAlert) error {
	tx, err := c.s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	scope := *c
	scope.tx = tx
	selected := make([]IncomingAlert, 0, len(alerts))
	for _, alert := range alerts {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM runtime_policies WHERE enabled AND id=$1 AND COALESCE(active_from,updated_at) <= $2)`, alert.RuleID, alert.Timestamp).Scan(&active); err != nil {
			return err
		}
		if active {
			selected = append(selected, alert)
		}
	}
	if err := scope.InsertAlerts(ctx, selected); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (c *Scoped) InsertAlerts(ctx context.Context, alerts []IncomingAlert) error {
	if len(alerts) == 0 {
		return nil
	}
	rows := make([][]any, 0, len(alerts))
	for _, a := range alerts {
		data := a.Data
		if len(data) == 0 {
			data = json.RawMessage(`{}`)
		}
		ts := a.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		rows = append(rows, []any{
			c.id, ts, a.Source, a.DetType, a.RuleID, a.RuleName, a.Severity,
			a.Namespace, a.Target, a.Syscall, a.Detail, a.Fingerprint, data,
		})
	}
	_, err := c.db().CopyFrom(ctx, pgx.Identifier{"alerts"},
		[]string{"cluster_id", "ts", "source", "det_type", "rule_id", "rule_name", "severity",
			"namespace", "target", "syscall", "detail", "fingerprint", "data"},
		pgx.CopyFromRows(rows))
	return err
}

func (s *Store) LoadAlertRules(ctx context.Context, detType string) ([]json.RawMessage, error) {
	if detType == "bridge-runtime" {
		return s.listJSONBlobs(ctx, `SELECT data || jsonb_build_object('activeFrom',COALESCE(active_from,updated_at))
          FROM runtime_policies WHERE alert_only AND enabled AND COALESCE(det_type,'') IN ('','Runtime','Syscall','Binary','LSM','Tracepoint')`)
	}
	q := `SELECT data FROM runtime_policies WHERE alert_only = TRUE AND enabled = TRUE`
	args := []any{}
	if detType != "" {
		args = append(args, detType)
		q += ` AND det_type = $1`
	}
	return s.listJSONBlobs(ctx, q, args...)
}

func (s *Store) GetEnabledIntegration(ctx context.Context, kind string) (json.RawMessage, bool, error) {
	var cfg json.RawMessage
	err := s.pool.QueryRow(ctx,
		`SELECT config FROM integrations WHERE kind = $1 AND enabled = TRUE`, kind).Scan(&cfg)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return cfg, true, nil
}

const auditEventsSinceWindow = 24 * time.Hour

func (c *Scoped) QueryAuditEventsSince(ctx context.Context, since string, limit int) ([]json.RawMessage, string, error) {
	sinceID, _ := strconv.ParseInt(since, 10, 64)
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	now := time.Now()
	rows, err := c.s.pool.Query(ctx,
		`SELECT id, data FROM audit_events
		  WHERE cluster_id = $1 AND id > $2 AND ts >= $4 AND ts <= $5 ORDER BY id LIMIT $3`,
		pgx.QueryExecModeExec, c.id, sinceID, limit, now.Add(-auditEventsSinceWindow), now.Add(time.Hour))
	if err != nil {
		return nil, since, err
	}
	defer rows.Close()
	events := make([]json.RawMessage, 0, limit)
	lastID := since
	if lastID == "" {
		lastID = "0"
	}
	for rows.Next() {
		var id int64
		var data json.RawMessage
		if err := rows.Scan(&id, &data); err != nil {
			continue
		}
		events = append(events, data)
		lastID = strconv.FormatInt(id, 10)
	}
	return events, lastID, rows.Err()
}

func (c *Scoped) PutSnapshotCache(ctx context.Context, key string, data []byte, etag string) error {
	_, err := c.s.pool.Exec(ctx,
		`INSERT INTO snapshot_cache (cluster_id, key, data, etag, updated_at) VALUES ($1,$2,$3,$4,NOW())
		 ON CONFLICT (cluster_id, key) DO UPDATE SET data=$3, etag=$4, updated_at=NOW()`,
		c.id, key, data, etag)
	return err
}

func (c *Scoped) GetSnapshotCache(ctx context.Context, key string) ([]byte, string, error) {
	var data []byte
	var etag string
	err := c.s.pool.QueryRow(ctx,
		`SELECT data, etag FROM snapshot_cache WHERE cluster_id=$1 AND key=$2`,
		c.id, key).Scan(&data, &etag)
	if err != nil {
		return nil, "", err
	}
	return data, etag, nil
}
