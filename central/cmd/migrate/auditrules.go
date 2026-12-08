package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wolfee-watcher/central/internal/schema"
	"github.com/wolfee-watcher/pkg/auditrules"
)

type legacyAuditPolicy struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Enabled     *bool    `json:"enabled"`
	AlertOnly   bool     `json:"alertOnly"`
	Sev         string   `json:"sev"`
	Namespace   string   `json:"namespace"`
	AuditChecks []string `json:"auditChecks"`
}

const legacyNameLimit = 120

func fitName(s string, limit int) string {
	for len(s) > limit && len(s) > 0 {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return strings.TrimSpace(s)
}

func legacyRules(p legacyAuditPolicy) ([]auditrules.Rule, error) {
	if p.ID == "" || len(p.AuditChecks) == 0 {
		return nil, fmt.Errorf("policy %q has no ID or audit checks", p.ID)
	}
	enabled := p.Enabled == nil || *p.Enabled
	sev := strings.ToLower(strings.TrimSpace(p.Sev))
	if sev != "" {
		valid := false
		for _, known := range auditrules.Severities {
			if sev == known {
				valid = true
			}
		}
		if !valid {
			return nil, fmt.Errorf("policy %q has unsupported severity %q", p.ID, p.Sev)
		}
	}
	var out []auditrules.Rule
	for _, check := range p.AuditChecks {
		b, ok := auditrules.LookupBuiltin(check)
		if !ok {
			return nil, fmt.Errorf("policy %q has unsupported check %q; source policy preserved", p.ID, check)
		}
		r := b.Rule()
		r.ID = p.ID + ":" + check
		r.Origin = auditrules.OriginCustom
		r.Group = "Custom"
		r.Enabled = enabled
		r.Alert = p.AlertOnly && enabled
		r.Name = b.Name
		if name := strings.TrimSpace(p.Name); name != "" {
			r.Name = fitName(name, legacyNameLimit)
			if len(p.AuditChecks) > 1 {
				r.Name = fitName(name, legacyNameLimit-len(b.Name)-2) + ": " + b.Name
			}
		}
		for _, known := range auditrules.Severities {
			if sev == known {
				r.Severity = sev
			}
		}
		if b.Kind != auditrules.KindExec && b.Kind != auditrules.KindAttach && b.Kind != auditrules.KindPortForward {
			r.Spec.NS = strings.TrimSpace(p.Namespace)
		}
		r.Normalize()
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("policy %q check %q: %w", p.ID, check, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func insertAuditRule(ctx context.Context, tx pgx.Tx, r auditrules.Rule, by string) (bool, error) {
	spec, err := json.Marshal(r.Spec)
	if err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx,
		`INSERT INTO audit_rules (id, name, grp, origin, enabled, alert, severity, spec, updated_by)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		 ON CONFLICT (id) DO NOTHING`,
		r.ID, r.Name, r.Group, r.Origin, r.Enabled, r.Alert, r.Severity, spec, by)
	if err != nil {
		return false, fmt.Errorf("insert audit rule %q: %w", r.ID, err)
	}
	return tag.RowsAffected() > 0, nil
}

func addBuiltinRules(ctx context.Context, pool *pgxpool.Pool) error {
	builtins := map[string]auditrules.Rule{}
	for _, r := range auditrules.BuiltinRules() {
		builtins[r.ID] = r
	}
	for _, addition := range schema.BuiltinRuleAdditions {
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ($1) ON CONFLICT DO NOTHING`, addition.Version)
		if err != nil {
			tx.Rollback(ctx)
			return err
		}
		if tag.RowsAffected() == 0 {
			tx.Rollback(ctx)
			continue
		}
		added := 0
		for _, id := range addition.IDs {
			r, ok := builtins[id]
			if !ok {
				tx.Rollback(ctx)
				return fmt.Errorf("built-in rule %q of %s is not in the catalog", id, addition.Version)
			}
			inserted, err := insertAuditRule(ctx, tx, r, "migration")
			if err != nil {
				tx.Rollback(ctx)
				return err
			}
			if inserted {
				added++
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		slog.Info("audit_rules_added", "component", "central/audit-rules", "version", addition.Version, "added", added)
	}
	return nil
}

func migrateAuditRules(ctx context.Context, pool *pgxpool.Pool) error {
	var done bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`,
		schema.AuditRulesVersion).Scan(&done); err != nil {
		return err
	}
	if done {
		return nil
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	builtins := 0
	for _, r := range auditrules.BuiltinRules() {
		added, err := insertAuditRule(ctx, tx, r, "migration")
		if err != nil {
			return err
		}
		if added {
			builtins++
		}
	}

	rows, err := tx.Query(ctx, `SELECT data FROM runtime_policies WHERE data->>'detType' = 'Audit' FOR UPDATE`)
	if err != nil {
		return fmt.Errorf("read audit policies: %w", err)
	}
	var policies []legacyAuditPolicy
	kept := 0
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return err
		}
		var p legacyAuditPolicy
		if err := json.Unmarshal(raw, &p); err != nil || p.ID == "" {
			kept++
			slog.Warn("audit_policy_unreadable", "component", "central/audit-rules", "error", err)
			continue
		}
		policies = append(policies, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	converted := 0
	var convertedIDs, convertedChecks []string
	for _, p := range policies {
		rules, err := legacyRules(p)
		if err != nil {
			kept++
			slog.Warn("audit_policy_not_converted", "component", "central/audit-rules", "error", err)
			continue
		}
		for _, r := range rules {
			added, err := insertAuditRule(ctx, tx, r, "migration")
			if err != nil {
				return err
			}
			if added {
				converted++
			}
		}
		convertedIDs = append(convertedIDs, p.ID)
		convertedChecks = append(convertedChecks, p.AuditChecks...)
	}
	// Policy Management retains the collection scope. Converted rules classify admitted audit events.

	if _, err := tx.Exec(ctx,
		`UPDATE audit_rules SET enabled = FALSE WHERE origin = $1 AND updated_by = 'migration' AND id = ANY($2::text[])`,
		auditrules.OriginBuiltin, convertedChecks); err != nil {
		return fmt.Errorf("disable built-in rules replaced by converted policies: %w", err)
	}

	moved, err := tx.Exec(ctx,
		`INSERT INTO audit_violations
		   (cluster_id, ts, last_seen, rule_id, rule_name, sev, kind, resource, namespace, name, actor,
		    fingerprint, state, state_expires_at, state_changed_at, data)
		 SELECT cluster_id, ts, last_seen, rule_id, rule_name, sev,
		        COALESCE(data->>'kind', ''), COALESCE(data->>'resource', ''), namespace, pod,
		        COALESCE(data->>'user', ''), fingerprint, state, state_expires_at, state_changed_at, data
		   FROM kvisior_violations
		  WHERE vtype = 'audit'
		 ON CONFLICT DO NOTHING`)
	if err != nil {
		return fmt.Errorf("move audit violations: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM kvisior_violations WHERE vtype = 'audit'`); err != nil {
		return fmt.Errorf("remove moved audit violations: %w", err)
	}

	if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ($1) ON CONFLICT DO NOTHING`, schema.AuditRulesVersion); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	slog.Info("audit_rules_seeded", "component", "central/audit-rules", "builtins", builtins, "policies", len(convertedIDs), "converted", converted, "unconverted", kept, "violations_moved", moved.RowsAffected())
	return nil
}

// Older releases converted collection policies into classifier rows and deleted
// the original rows. Restore only scopes that the conversion actually retained.
func restoreAuditCollection(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES('0028-restore-audit-collection') ON CONFLICT DO NOTHING`)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	// A prior schema marker proves 0013 ran with the destructive, pre-0027
	// migrator. On newer installations an absent policy may be an explicit deletion.
	var oldConversion bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations old
       JOIN schema_migrations later ON later.applied_at>=old.applied_at
       WHERE old.version='0013-audit-rules' AND left(later.version,4) BETWEEN '0014' AND '0026'
         AND later.version NOT LIKE '%-builtin-%')`).Scan(&oldConversion); err != nil {
		return err
	}
	if !oldConversion {
		var unknown int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_rules a
            WHERE a.origin='custom' AND a.id LIKE '%:%' AND (a.enabled OR a.alert)
              AND NOT EXISTS(SELECT 1 FROM runtime_policies p WHERE starts_with(a.id,p.id||':'))`).Scan(&unknown); err != nil {
			return err
		}
		if unknown > 0 {
			slog.Warn("audit_collection_migration_skipped", "classifiers", unknown, "action", "confirm any intended collection scopes in Policy Management")
		}
		return tx.Commit(ctx)
	}
	var ordinary []string
	for _, c := range auditrules.Catalog {
		if c.Kind != auditrules.KindExec && c.Kind != auditrules.KindAttach && c.Kind != auditrules.KindPortForward {
			ordinary = append(ordinary, c.ID)
		}
	}
	for _, check := range auditrules.Catalog {
		access := check.Kind == auditrules.KindExec || check.Kind == auditrules.KindAttach || check.Kind == auditrules.KindPortForward
		// New rules use generated custom IDs. Converted ones use parent:check.
		// For access-only classifiers 0013 erased the namespace. Only an
		// unambiguous sibling from the same conversion can supply it.
		const scopes = `WITH candidates AS (
           SELECT a.*, left(a.id,length(a.id)-length($1)-1) parent
           FROM audit_rules a WHERE a.origin='custom' AND right(a.id,length($1)+1)=':'||$1
        ), scoped AS (
           SELECT c.*, CASE WHEN NOT $2::boolean THEN COALESCE(c.spec->>'ns','*') ELSE (
             SELECT CASE WHEN count(DISTINCT COALESCE(s.spec->>'ns','*'))=1 THEN min(COALESCE(s.spec->>'ns','*')) END
             FROM unnest($3::text[]) k JOIN audit_rules s ON s.id=c.parent||':'||k AND s.origin='custom'
             WHERE s.created_at=c.created_at) END ns FROM candidates c
           WHERE NOT EXISTS(SELECT 1 FROM runtime_policies p WHERE p.id=c.parent)
        ) `
		var missing int
		if err := tx.QueryRow(ctx, scopes+`SELECT count(*) FROM scoped WHERE ns IS NULL AND (enabled OR alert)`, check.ID, access, ordinary).Scan(&missing); err != nil {
			return err
		}
		if missing > 0 {
			slog.Warn("audit_scope_requires_operator", "check", check.ID, "policies", missing, "action", "select the original namespace in Policy Management")
		}
		_, err = tx.Exec(ctx, scopes+`INSERT INTO runtime_policies(id,data,updated_at,active_from)
           SELECT recovered,jsonb_build_object('id',recovered,'name',name,'detType','Audit','enabled',enabled OR alert,
             'sev',severity,'alertOnly',alert,'namespace',CASE WHEN ns='*' THEN '' ELSE ns END,
             'auditChecks',jsonb_build_array($1::text)),updated_at,created_at
           FROM (SELECT scoped.*, 'restored-'||encode(sha256(convert_to(id,'UTF8')),'hex') recovered FROM scoped WHERE ns IS NOT NULL) r
           ON CONFLICT(id) DO NOTHING`, check.ID, access, ordinary)
		if err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// Upgrade only the policy selection schema on an existing managed installation.
// Container-specific role and bootstrap credentials are intentionally unnecessary.
func upgradePolicyRetention(ctx context.Context, pool *pgxpool.Pool) error {
	var ready bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version IN ('0027-policy-retention','0028-audit-admission'))`).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return fmt.Errorf("policy retention upgrade requires schema 0027")
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE runtime_policies ADD COLUMN IF NOT EXISTS active_from timestamptz;
       ALTER TABLE audit_rules ADD COLUMN IF NOT EXISTS active_from timestamptz;`); err != nil {
		return err
	}
	for _, stmt := range schema.AuditSelectionInboxDDL {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	if err := restoreAuditCollection(ctx, pool); err != nil {
		return err
	}
	if err := addBuiltinRules(ctx, pool); err != nil {
		return err
	}
	_, err := pool.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES($1) ON CONFLICT DO NOTHING`, "0028-audit-admission")
	return err
}
