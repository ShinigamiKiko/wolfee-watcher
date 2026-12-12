package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wolfee-watcher/pkg/auditrules"
)

const (
	AuditOriginAdmission = "admission"
	AuditOriginAPILog    = "apilog"
	AuditOriginBoth      = "both"

	auditJoinSlack = time.Hour
	auditTwinSlack = 30 * time.Second
)

var ErrAuditRuleExists = errors.New("store: audit rule already exists")

func scanAuditRule(row pgx.Row) (auditrules.Rule, error) {
	var r auditrules.Rule
	var spec []byte
	if err := row.Scan(&r.ID, &r.Name, &r.Group, &r.Origin, &r.Enabled, &r.Alert, &r.Severity, &spec, &r.UpdatedBy, &r.UpdatedAt); err != nil {
		return r, err
	}
	if len(spec) > 0 {
		if err := json.Unmarshal(spec, &r.Spec); err != nil {
			return r, fmt.Errorf("audit rule %q spec: %w", r.ID, err)
		}
	}
	r.Normalize()
	return r, nil
}

const auditRuleColumns = `id, name, grp, origin, enabled, alert, severity, spec, updated_by, updated_at`

const auditSelectionRuleColumns = `id, name, grp, origin, enabled, alert, severity, spec, updated_by, COALESCE(active_from,updated_at)`

func (s *Store) ListAuditRules(ctx context.Context) ([]auditrules.Rule, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+auditRuleColumns+` FROM audit_rules ORDER BY (origin = 'builtin'), created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []auditrules.Rule{}
	for rows.Next() {
		r, err := scanAuditRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetAuditRule(ctx context.Context, id string) (auditrules.Rule, bool, error) {
	r, err := scanAuditRule(s.pool.QueryRow(ctx,
		`SELECT `+auditRuleColumns+` FROM audit_rules WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

func (s *Store) AuditRulesStamp(ctx context.Context) (string, error) {
	var n int
	var latest *time.Time
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*), MAX(updated_at) FROM audit_rules`).Scan(&n, &latest); err != nil {
		return "", err
	}
	if latest == nil {
		return fmt.Sprintf("%d", n), nil
	}
	return fmt.Sprintf("%d/%d", n, latest.UnixNano()), nil
}

func (s *Store) CreateAuditRule(ctx context.Context, r auditrules.Rule) error {
	spec, err := json.Marshal(r.Spec)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO audit_rules (id, name, grp, origin, enabled, alert, severity, spec, updated_by)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		r.ID, r.Name, r.Group, r.Origin, r.Enabled, r.Alert, r.Severity, spec, r.UpdatedBy)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrAuditRuleExists
	}
	return err
}

func (s *Store) UpdateAuditRule(ctx context.Context, r auditrules.Rule) (bool, error) {
	spec, err := json.Marshal(r.Spec)
	if err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE audit_rules
		    SET active_from = CASE WHEN spec IS DISTINCT FROM $6::jsonb OR (enabled OR alert) IS DISTINCT FROM ($3::boolean OR $4::boolean) THEN NOW() ELSE COALESCE(active_from,updated_at) END,
		        name = $2, enabled = $3, alert = $4, severity = $5, spec = $6, updated_by = $7, updated_at = NOW()
		  WHERE id = $1`,
		r.ID, r.Name, r.Enabled, r.Alert, r.Severity, spec, r.UpdatedBy)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Store) DeleteAuditRule(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM audit_rules WHERE id = $1`, id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Store) RestoreBuiltinAuditRules(ctx context.Context, by string) (int, error) {
	restored := 0
	for _, r := range auditrules.BuiltinRules() {
		r.UpdatedBy = by
		err := s.CreateAuditRule(ctx, r)
		if errors.Is(err, ErrAuditRuleExists) {
			continue
		}
		if err != nil {
			return restored, err
		}
		restored++
	}
	return restored, nil
}

type AuditRuleStat struct {
	Violations int        `json:"violations"`
	Hits       int64      `json:"hits"`
	LastSeen   *time.Time `json:"lastSeen,omitempty"`
}

func (c *Scoped) AuditRuleStats(ctx context.Context) (map[string]AuditRuleStat, error) {
	rows, err := c.db().Query(ctx,
		`SELECT rule_id, COUNT(*), COALESCE(SUM(hits), 0), MAX(last_seen)
		   FROM audit_violations WHERE cluster_id = $1 GROUP BY rule_id`, c.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]AuditRuleStat{}
	for rows.Next() {
		var id string
		var st AuditRuleStat
		if err := rows.Scan(&id, &st.Violations, &st.Hits, &st.LastSeen); err != nil {
			return nil, err
		}
		out[id] = st
	}
	return out, rows.Err()
}

type AuditViolationWrite struct {
	RuleID      string
	RuleName    string
	Sev         string
	Kind        string
	Resource    string
	Namespace   string
	Name        string
	Actor       string
	SourceIP    string
	Fingerprint string
	Data        json.RawMessage
}

func (c *Scoped) WriteAuditViolation(ctx context.Context, v AuditViolationWrite) error {
	_, err := c.db().Exec(ctx,
		`INSERT INTO audit_violations
		   (cluster_id, rule_id, rule_name, sev, kind, resource, namespace, name, actor, source_ip, fingerprint, data, last_seen)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())
		 ON CONFLICT (cluster_id, fingerprint) WHERE fingerprint != '' DO UPDATE SET
		    data      = EXCLUDED.data,
		    rule_name = EXCLUDED.rule_name,
		    sev       = EXCLUDED.sev,
		    source_ip = CASE WHEN EXCLUDED.source_ip != '' THEN EXCLUDED.source_ip ELSE audit_violations.source_ip END,
		    hits      = audit_violations.hits + 1,
		    last_seen = NOW(),
		    state = CASE
		              WHEN audit_violations.state IN ('FP','ACK','DISMISSED')
		                   AND audit_violations.state_expires_at IS NOT NULL
		                   AND audit_violations.state_expires_at < NOW()
		              THEN 'ACTIVE'
		              ELSE audit_violations.state
		            END,
		    state_expires_at = CASE
		              WHEN audit_violations.state IN ('FP','ACK','DISMISSED')
		                   AND audit_violations.state_expires_at IS NOT NULL
		                   AND audit_violations.state_expires_at < NOW()
		              THEN NULL
		              ELSE audit_violations.state_expires_at
		            END`,
		c.id, v.RuleID, v.RuleName, v.Sev, v.Kind, v.Resource, v.Namespace, v.Name, v.Actor, v.SourceIP, v.Fingerprint, v.Data)
	return err
}

type AuditEventInsert struct {
	Raw      json.RawMessage
	Event    *auditrules.Event
	Origin   string
	RuleID   string
	Sev      string
	Silenced bool
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (c *Scoped) InsertAuditEvents(ctx context.Context, items []AuditEventInsert) error {
	silences, err := c.activeAuditSilences(ctx)
	if err != nil {
		return fmt.Errorf("audit silences: %w", err)
	}
	flagged, err := c.s.auditRollupsReady(ctx, c.db())
	if err != nil {
		return err
	}
	rows := make([][]any, 0, len(items))
	stored := make([]int, 0, len(items))
	stamps := make([]time.Time, 0, len(items))
	matched := make([]int64, 0, len(items))
	for i, it := range items {
		ev := it.Event
		ts := ev.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		ts, keep := partitionedTS(ts, AuditRetention())
		if !keep {
			continue
		}
		var silence int64
		if ev.ID != "" {
			silence = firstSilence(silences, ev)
		}
		stored = append(stored, i)
		stamps = append(stamps, ts)
		matched = append(matched, silence)
		row := []any{
			c.id, ts, ev.User, ev.Kind, ev.Namespace, ev.Resource, it.Raw,
			nullable(ev.ID), ev.Name, nullable(ev.SourceIP()), ev.Allowed, it.Origin,
			nullable(it.RuleID), nullable(it.Sev),
		}
		if flagged {
			row = append(row, silence != 0)
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil
	}
	cols := []string{"cluster_id", "ts", "user", "kind", "ns", "resource", "data",
		"event_uid", "name", "source_ip", "allowed", "origin", "rule_id", "sev"}
	if flagged {
		cols = append(cols, "silenced")
	}
	if _, err := c.db().CopyFrom(ctx, pgx.Identifier{"audit_events"}, cols, pgx.CopyFromRows(rows)); err != nil {
		return err
	}
	if err := c.invalidateRollupHours(ctx, stamps...); err != nil {
		return fmt.Errorf("audit rollups: %w", err)
	}
	for n, i := range stored {
		it := &items[i]
		id := matched[n]
		if id == 0 {
			continue
		}
		if err := c.storeSilencedEvent(ctx, id, silencedRow{uid: it.Event.ID, origin: it.Origin, ruleID: it.RuleID, sev: it.Sev,
			ts: stamps[n], ev: it.Event, data: it.Raw}); err != nil {
			return fmt.Errorf("silenced audit event: %w", err)
		}
		it.Silenced = true
	}
	return nil
}

type AuditEnrichment struct {
	// Resolve a policy log event whose first stage had no outcome.
	ResolveUnknown     bool       `json:",omitempty"`
	CompletedAt        *time.Time `json:",omitempty"`
	PolicySelected     bool       `json:",omitempty"`
	EventUID           string
	SourceIPs          []string
	ClientIP           string
	UserAgent          string
	AuditID            string
	StatusCode         int32
	Allowed            bool
	At                 time.Time
	User               string
	Groups             []string
	ImpersonatedUser   string
	ImpersonatedGroups []string
	Attribution        string
	Event              *auditrules.Event `json:",omitempty"`
	Materialized       bool              `json:",omitempty"`
}

type AuditPendingKey struct {
	Cluster, Key string
}

func (s *Store) StaleAuditPending(ctx context.Context, cluster string, grace time.Duration, limit int) ([]AuditPendingKey, error) {
	elsewhere := []string{}
	if cluster != "" {
		s = s.forCluster(cluster)
	} else {
		elsewhere = append(elsewhere, s.router.Clusters()...)
	}
	rows, err := s.pool.Query(ctx,
		`SELECT cluster_id, event_key FROM audit_ingest_state
		  WHERE NOT admitted AND pending IS NOT NULL AND jsonb_typeof(pending->'Event') = 'object'
		    AND created_at < clock_timestamp() - $1::interval AND ($3 = '' OR cluster_id = $3)
		    AND NOT (cluster_id = ANY($4))
		  ORDER BY created_at LIMIT $2`,
		fmt.Sprintf("%d milliseconds", grace.Milliseconds()), limit, cluster, elsewhere)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditPendingKey
	for rows.Next() {
		var k AuditPendingKey
		if err := rows.Scan(&k.Cluster, &k.Key); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (c *Scoped) MergeAdmissionDetails(ctx context.Context, eventUID string, around time.Time, details map[string]any) (AuditEventRow, bool, error) {
	uid := eventUID
	patch, err := json.Marshal(details)
	if err != nil {
		return AuditEventRow{}, false, err
	}
	from, to := auditJoinWindow(around)
	var row AuditEventRow
	var ruleID, sev *string
	err = c.db().QueryRow(ctx,
		`UPDATE audit_events SET origin = $5,
		        data = data || CASE WHEN COALESCE(data->>'impersonatedUser', '') <> '' THEN $6::jsonb - 'serviceAccount' ELSE $6::jsonb END
		  WHERE cluster_id = $1 AND event_uid = $2 AND ts >= $3 AND ts <= $4 AND origin = $7
		 RETURNING id, ts, rule_id, sev, data`,
		pgx.QueryExecModeExec,
		c.id, eventUID, from, to, AuditOriginBoth, string(StorableJSON(patch)), AuditOriginAPILog,
	).Scan(&row.ID, &row.Ts, &ruleID, &sev, &row.Data)
	if errors.Is(err, pgx.ErrNoRows) {
		return row, false, nil
	}
	if err != nil {
		return row, false, err
	}
	row.Origin = AuditOriginBoth
	if ruleID != nil {
		row.RuleID = *ruleID
	}
	if sev != nil {
		row.Sev = *sev
	}
	if err := c.silenceStoredEvent(ctx, &row, uid); err != nil {
		return row, true, fmt.Errorf("silenced audit event: %w", err)
	}
	return row, true, nil
}

type AuditEventRow struct {
	ID            int64           `json:"id"`
	Ts            time.Time       `json:"ts"`
	RuleID        string          `json:"ruleId,omitempty"`
	Sev           string          `json:"sev,omitempty"`
	Origin        string          `json:"origin,omitempty"`
	Data          json.RawMessage `json:"data"`
	Silenced      bool            `json:"-"`
	NewlySilenced bool            `json:"-"`
}

func (c *Scoped) EnrichAuditEvent(ctx context.Context, en AuditEnrichment) (AuditEventRow, bool, error) {
	uid := en.EventUID
	ip := en.ClientIP
	if ip == "" {
		ip = auditrules.ClientIP(en.SourceIPs, nil)
	}
	fields := map[string]any{
		"sourceIPs":  en.SourceIPs,
		"clientIP":   ip,
		"userAgent":  en.UserAgent,
		"auditID":    en.AuditID,
		"statusCode": en.StatusCode,
		"allowed":    en.Allowed,
	}
	if en.CompletedAt != nil {
		fields["completedAt"] = en.CompletedAt
	}
	if en.User != "" {
		fields["user"] = en.User
		fields["groups"] = en.Groups
		fields["serviceAccount"] = ""
		if en.ImpersonatedUser != "" {
			fields["impersonatedUser"] = en.ImpersonatedUser
			fields["impersonatedGroups"] = en.ImpersonatedGroups
		}
		if en.Attribution != "" {
			fields["attribution"] = en.Attribution
		}
	}
	patch, err := json.Marshal(fields)
	if err != nil {
		return AuditEventRow{}, false, err
	}
	from, to := auditJoinWindow(en.At)
	var row AuditEventRow
	var ruleID, sev *string
	err = c.db().QueryRow(ctx,
		`UPDATE audit_events
		    SET source_ip = $3, allowed = $4,
                origin = CASE WHEN origin=$9 THEN $5 ELSE origin END, data = data || $6::jsonb,
		        "user" = CASE WHEN $10 <> '' THEN $10 ELSE "user" END
		  WHERE cluster_id = $1 AND event_uid = $2 AND ts >= $7 AND ts <= $8
            AND (origin = $9 OR ($11 AND allowed IS NULL AND origin IN ($5,$12)))
		 RETURNING id, ts, rule_id, sev, data, origin`,
		pgx.QueryExecModeExec,
		c.id, en.EventUID, nullable(ip), en.Allowed, AuditOriginBoth, string(patch),
		from, to, AuditOriginAdmission, en.User, en.ResolveUnknown, AuditOriginAPILog,
	).Scan(&row.ID, &row.Ts, &ruleID, &sev, &row.Data, &row.Origin)
	if errors.Is(err, pgx.ErrNoRows) {
		return row, false, nil
	}
	if err != nil {
		return row, false, err
	}
	if ruleID != nil {
		row.RuleID = *ruleID
	}
	if sev != nil {
		row.Sev = *sev
	}
	if err := c.invalidateRollupHours(ctx, row.Ts); err != nil {
		return row, true, fmt.Errorf("audit rollups: %w", err)
	}
	if err := c.silenceStoredEvent(ctx, &row, uid); err != nil {
		return row, true, fmt.Errorf("silenced audit event: %w", err)
	}
	return row, true, nil
}

func (c *Scoped) MarkAuditEventRule(ctx context.Context, row AuditEventRow, uid, ruleID, sev string) error {
	if _, err := c.db().Exec(ctx,
		`UPDATE audit_events SET rule_id = $4, sev = $5 WHERE cluster_id = $1 AND id = $2 AND ts = $3`,
		pgx.QueryExecModeExec, c.id, row.ID, row.Ts, ruleID, sev); err != nil {
		return err
	}
	if err := c.invalidateRollupHours(ctx, row.Ts); err != nil {
		return err
	}
	if !row.Silenced {
		return nil
	}
	_, err := c.db().Exec(ctx,
		`UPDATE audit_silenced_events SET rule_id = $3, sev = $4 WHERE cluster_id = $1 AND event_uid = $2`,
		c.id, uid, ruleID, sev)
	return err
}

type AuditEventQuery struct {
	From       time.Time
	To         time.Time
	User       string
	Namespace  string
	Kind       string
	Resource   string
	SourceIP   string
	Result     string
	Search     string
	DangerOnly bool
	Object     *AuditObject
	BeforeTs   time.Time
	BeforeID   int64
	Limit      int

	users []string
}

type AuditObject struct {
	Resource  string `json:"resource"`
	Namespace string `json:"ns"`
	Name      string `json:"name"`
}

const auditDangerExpr = `(rule_id IS NOT NULL OR COALESCE(allowed, TRUE) = FALSE)`

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func (c *Scoped) auditWhere(ctx context.Context, q AuditEventQuery) (string, []any) {
	return c.auditWhereWith(ctx, q, []any{c.id})
}

func (c *Scoped) auditWhereWith(ctx context.Context, q AuditEventQuery, args []any) (string, []any) {
	where := []string{"cluster_id = $1"}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if !q.From.IsZero() {
		add("ts >= $%d", q.From)
	}
	if !q.To.IsZero() {
		add("ts <= $%d", q.To)
	}
	if q.Namespace != "" {
		add("ns = $%d", q.Namespace)
	}
	if q.Kind != "" {
		add("kind = $%d", q.Kind)
	}
	if q.Resource != "" {
		add("resource LIKE $%d", likeEscape(strings.ToLower(q.Resource))+"%")
	}
	if q.SourceIP != "" {
		add("source_ip LIKE $%d", likeEscape(q.SourceIP)+"%")
	}
	if q.Object != nil {
		add("resource = $%d", q.Object.Resource)
		add("COALESCE(ns, '') = $%d", q.Object.Namespace)
		add("COALESCE(name, '') = $%d", q.Object.Name)
	}
	if q.Search != "" {
		args = append(args, "%"+likeEscape(q.Search)+"%")
		n := len(args)
		where = append(where, fmt.Sprintf(
			`("user" ILIKE $%d OR name ILIKE $%d OR ns ILIKE $%d OR resource ILIKE $%d OR source_ip ILIKE $%d OR kind ILIKE $%d)`,
			n, n, n, n, n, n))
	}
	where, args = userResultFilters(q, auditDangerExpr, where, args)
	return strings.Join(where, " AND ") + c.silencedFilter(ctx), args
}

func userResultFilters(q AuditEventQuery, danger string, where []string, args []any) ([]string, []any) {
	if q.users != nil {
		args = append(args, q.users)
		where = append(where, fmt.Sprintf(`"user" = ANY($%d)`, len(args)))
	} else if q.User != "" {
		args = append(args, "%"+likeEscape(q.User)+"%")
		where = append(where, fmt.Sprintf(`"user" ILIKE $%d`, len(args)))
	}
	switch q.Result {
	case auditrules.ResultAllowed:
		where = append(where, "allowed IS NOT FALSE")
	case auditrules.ResultDenied:
		where = append(where, "allowed = FALSE")
	}
	if q.DangerOnly {
		where = append(where, danger)
	}
	return where, args
}

func (c *Scoped) QueryAuditEvents(ctx context.Context, q AuditEventQuery) ([]AuditEventRow, error) {
	limit := q.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	if q.User != "" && q.users == nil {
		users, ok, err := c.resolveAuditUsers(ctx, q)
		if err != nil {
			return nil, err
		}
		if ok && len(users) == 0 {
			return []AuditEventRow{}, nil
		}
		if ok {
			q.users = users
		}
	}
	out := make([]AuditEventRow, 0, limit)
	for _, w := range auditWindows(q) {
		part := q
		part.From, part.To = w[0], w[1]
		rows, err := c.queryAuditWindow(ctx, part, limit-len(out))
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (c *Scoped) queryAuditWindow(ctx context.Context, q AuditEventQuery, limit int) ([]AuditEventRow, error) {
	where, args := c.auditWhere(ctx, q)
	if !q.BeforeTs.IsZero() {
		args = append(args, q.BeforeTs, q.BeforeID)
		where += fmt.Sprintf(" AND (ts, id) < ($%d, $%d)", len(args)-1, len(args))
	}
	args = append(args, limit)
	rows, err := c.db().Query(ctx,
		`SELECT id, ts, COALESCE(rule_id, ''), COALESCE(sev, ''), COALESCE(origin, ''), data
		   FROM audit_events WHERE `+where+
			fmt.Sprintf(` ORDER BY ts DESC, id DESC LIMIT $%d`, len(args)), append([]any{pgx.QueryExecModeExec}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AuditEventRow, 0, limit)
	for rows.Next() {
		var r AuditEventRow
		if err := rows.Scan(&r.ID, &r.Ts, &r.RuleID, &r.Sev, &r.Origin, &r.Data); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type AuditBucket struct {
	Start     time.Time `json:"start"`
	Total     int64     `json:"total"`
	Dangerous int64     `json:"dangerous"`
}

func (c *Scoped) AuditEventHistogram(ctx context.Context, q AuditEventQuery, buckets int) ([]AuditBucket, int64, error) {
	if buckets <= 0 || buckets > 200 {
		buckets = 24
	}
	span := q.To.Sub(q.From)
	if span <= 0 {
		return nil, 0, errors.New("store: histogram needs a time range")
	}
	step := span / time.Duration(buckets)
	var counts map[int][2]int64
	var err error
	if rs, ok := c.rollupSpanFor(ctx, q); ok {
		counts, err = c.rollupHistogram(ctx, q, rs, buckets, step)
	} else {
		counts, err = c.rawHistogram(ctx, q, buckets, step)
	}
	if err != nil {
		return nil, 0, err
	}
	out := make([]AuditBucket, buckets)
	for i := range out {
		out[i].Start = q.From.Add(time.Duration(i) * step)
	}
	var total int64
	for b, v := range counts {
		if b < 0 || b >= buckets {
			continue
		}
		out[b].Total, out[b].Dangerous = v[0], v[1]
		total += v[0]
	}
	return out, total, nil
}

func (c *Scoped) rawHistogram(ctx context.Context, q AuditEventQuery, buckets int, step time.Duration) (map[int][2]int64, error) {
	where, args := c.auditWhere(ctx, q)
	return c.histogram(ctx, args, q.From, step, buckets, []func(func(string) string) string{rawBucketPart(where)})
}

type AuditGroup struct {
	Key       string       `json:"key"`
	Events    int64        `json:"events"`
	Dangerous int64        `json:"dangerous"`
	Denied    int64        `json:"denied"`
	Others    []string     `json:"others"`
	LastSeen  time.Time    `json:"lastSeen"`
	Object    *AuditObject `json:"object,omitempty"`
}

const AuditGroupsPageMax = 1000

func (c *Scoped) AuditEventGroups(ctx context.Context, q AuditEventQuery, by string, limit, offset int) ([]AuditGroup, error) {
	if limit <= 0 || limit > AuditGroupsPageMax {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	if by != "object" {
		if rs, ok := c.rollupSpanFor(ctx, q); ok {
			return c.rollupUserGroups(ctx, q, rs, limit, offset)
		}
	}
	key, other, object := `"user"`, `source_ip`, `'', '', ''`
	if by == "object" {
		key = `resource || '/' || CASE WHEN COALESCE(ns, '') = '' THEN '' ELSE ns || '/' END || COALESCE(NULLIF(name, ''), '*')`
		other = `"user"`
		object = `COALESCE(MIN(resource), ''), COALESCE(MIN(ns), ''), COALESCE(MIN(name), '')`
	}
	where, args := c.auditWhere(ctx, q)
	args = append(args, limit, offset)
	rows, err := c.db().Query(ctx, fmt.Sprintf(
		`SELECT %s AS k, COUNT(*), COUNT(*) FILTER (WHERE %s),
		        COUNT(*) FILTER (WHERE COALESCE(allowed, TRUE) = FALSE),
		        COALESCE((ARRAY_AGG(DISTINCT %s) FILTER (WHERE %s IS NOT NULL AND %s != ''))[1:6], '{}'),
		        MAX(ts), %s
		   FROM audit_events WHERE %s GROUP BY k ORDER BY 2 DESC, k LIMIT $%d OFFSET $%d`,
		key, auditDangerExpr, other, other, other, object, where, len(args)-1, len(args)), append([]any{pgx.QueryExecModeExec}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditGroup{}
	for rows.Next() {
		var g AuditGroup
		var obj AuditObject
		if err := rows.Scan(&g.Key, &g.Events, &g.Dangerous, &g.Denied, &g.Others, &g.LastSeen,
			&obj.Resource, &obj.Namespace, &obj.Name); err != nil {
			return nil, err
		}
		if by == "object" {
			g.Object = &obj
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (c *Scoped) AttachAuditViolationSource(ctx context.Context, eventUID, sourceIP, actor string, data json.RawMessage) error {
	if eventUID == "" {
		return nil
	}
	_, err := c.db().Exec(ctx,
		`UPDATE audit_violations
		    SET source_ip = $3, data = $4, actor = CASE WHEN $6 <> '' THEN $6 ELSE actor END
		  WHERE cluster_id = $1 AND data->>'id' = $2 AND last_seen > $5`,
		c.id, eventUID, sourceIP, data, time.Now().Add(-AuditRetention()), actor)
	return err
}

func (c *Scoped) AttachAuditAlertActor(ctx context.Context, eventUID string, around time.Time, actor string, data json.RawMessage) error {
	if eventUID == "" || actor == "" {
		return nil
	}
	from, to := auditJoinWindow(around)
	run := func(db auditDB) error {
		_, err := db.Exec(ctx,
			`UPDATE alerts
			    SET detail = CASE WHEN starts_with(detail, (data->>'user') || ' ')
			                      THEN $6 || substr(detail, char_length(data->>'user') + 1) ELSE detail END,
			        data = $7::jsonb
			  WHERE cluster_id = $1 AND source = $2 AND ts >= $3 AND ts <= $4 AND data->>'id' = $5`,
			pgx.QueryExecModeExec, c.id, auditAlertSource, from, to, eventUID, actor, string(data))
		return err
	}
	if c.tx == nil {
		return run(c.s.pool)
	}
	savepoint, err := c.tx.Begin(ctx)
	if err != nil {
		return err
	}
	if err := run(savepoint); err != nil {
		_ = savepoint.Rollback(ctx)
		return err
	}
	return savepoint.Commit(ctx)
}

var auditInformerResources = map[string]bool{
	"mutatingwebhookconfigurations":   true,
	"validatingwebhookconfigurations": true,
}

func AuditInformerResource(resource string) bool { return auditInformerResources[resource] }

func (c *Scoped) LockAuditObject(ctx context.Context, kind, resource, name string) error {
	_, err := c.db().Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		pgx.QueryExecModeExec, strings.Join([]string{"audit-object", c.id, kind, resource, name}, "|"))
	return err
}

func (c *Scoped) MergeAuditObjectMeta(ctx context.Context, eventUID string, around time.Time, meta map[string]string) error {
	fields := map[string]string{}
	for k, v := range meta {
		if v != "" {
			fields[k] = v
		}
	}
	patch, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	_, err = c.db().Exec(ctx,
		`UPDATE audit_events SET origin = $5,
		        data = data || CASE WHEN COALESCE(data->>'impersonatedUser', '') <> '' THEN $6::jsonb - 'serviceAccount' ELSE $6::jsonb END
		  WHERE cluster_id = $1 AND event_uid = $2 AND ts >= $3 AND ts <= $4 AND origin = $7`,
		pgx.QueryExecModeExec,
		c.id, eventUID, around.Add(-auditTwinSlack), around.Add(auditTwinSlack), AuditOriginBoth, string(patch), AuditOriginAPILog)
	return err
}

type AuditTwin struct {
	EventUID            string
	Origin              string
	Source              string
	ObjectUID           string
	ResourceVersion     string
	PrevResourceVersion string
	At                  time.Time
	CompletedAt         time.Time
}

func (c *Scoped) FindAuditTwins(ctx context.Context, kind, resource, name string, around time.Time) ([]AuditTwin, error) {
	rows, err := c.db().Query(ctx,
		`SELECT event_uid, COALESCE(origin, ''), COALESCE(data->>'source', ''), COALESCE(data->>'uid', ''),
		        COALESCE(data->>'resourceVersion', ''), COALESCE(data->>'prevResourceVersion', ''),
		        ts, COALESCE(data->>'completedAt', '')
		   FROM audit_events
		  WHERE cluster_id = $1 AND kind = $2 AND resource = $3 AND name = $4
		    AND ts >= $5 AND ts <= $6 AND event_uid IS NOT NULL AND allowed IS DISTINCT FROM false
		    AND COALESCE(data->>'unchanged', '') <> 'true'
		  ORDER BY ABS(EXTRACT(EPOCH FROM (ts - $7::timestamptz)))`,
		pgx.QueryExecModeExec,
		c.id, kind, resource, name, around.Add(-auditTwinSlack), around.Add(auditTwinSlack), around)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditTwin
	for rows.Next() {
		var t AuditTwin
		var completed string
		if err := rows.Scan(&t.EventUID, &t.Origin, &t.Source, &t.ObjectUID, &t.ResourceVersion, &t.PrevResourceVersion, &t.At, &completed); err != nil {
			return nil, err
		}
		t.CompletedAt = t.At
		if at, err := time.Parse(time.RFC3339Nano, completed); err == nil {
			t.CompletedAt = at
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

type AuditSource struct {
	Origin   string    `json:"origin"`
	LastSeen time.Time `json:"lastSeen"`
	Events   int64     `json:"events"`
}

func (c *Scoped) AuditSources(ctx context.Context) ([]AuditSource, error) {
	rows, err := c.db().Query(ctx,
		`SELECT COALESCE(origin, $3), MAX(ts), COUNT(*)
		   FROM audit_events WHERE cluster_id = $1 AND ts > $2 AND ts <= $4 GROUP BY 1`,
		pgx.QueryExecModeExec, c.id, time.Now().Add(-time.Hour), AuditOriginAdmission, time.Now().Add(time.Minute))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditSource{}
	for rows.Next() {
		var s AuditSource
		if err := rows.Scan(&s.Origin, &s.LastSeen, &s.Events); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
