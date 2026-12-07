package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/blockpolicy/activity"
	"github.com/wolfee-watcher/pkg/auditrules"
)

func (c *Scoped) RecordPolicyHits(ctx context.Context, ev *auditrules.Event, hits []activity.Hit) error {
	if ev.AuditID == "" {
		return nil
	}
	tx, err := c.s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	scoped := &Scoped{s: c.s, id: c.id, tx: tx}
	for _, h := range hits {
		if h.Policy == "" || h.Index < 0 {
			continue
		}
		entry := activity.Entry{Hit: h, At: ev.Timestamp, AuditID: ev.AuditID, Namespace: ev.Namespace, Resource: ev.Resource, Name: ev.Name, User: ev.User}
		if ev.Resource == "pods" {
			entry.Pod = ev.Name
		}
		raw, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		// Preserve the fingerprint of synthetic hits stored before binding attribution was introduced.
		bindingKey := h.Binding
		if bindingKey == "" {
			bindingKey = h.Policy
		}
		fp := fmt.Sprintf("block-policy:%s:%s:%s:%d", ev.AuditID, h.Policy, bindingKey, h.Index)
		tag, err := tx.Exec(ctx, `INSERT INTO kvisior_violations(cluster_id,ts,vtype,rule_id,rule_name,sev,namespace,pod,fingerprint,data,last_seen)
  VALUES($1,$2,'block-policy',$3,$3,'medium',$4,$5,$6,$7,$2)
  ON CONFLICT(cluster_id,fingerprint) WHERE fingerprint != '' DO NOTHING`, c.id, ev.Timestamp, h.Policy, ev.Namespace, entry.Pod, fp, raw)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 || !h.Alert {
			continue
		}
		if err := scoped.InsertAlerts(ctx, []IncomingAlert{{Timestamp: ev.Timestamp, Source: "block-policy", DetType: "admission", RuleID: h.Policy, RuleName: h.Policy, Severity: "medium", Namespace: ev.Namespace, Target: ev.Name, Detail: h.Message, Fingerprint: fp, Data: raw}}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
func (c *Scoped) PolicyActivity(ctx context.Context, policy string, alerts bool, before int64, limit int) (activity.Page, error) {
	page := activity.Page{Items: []activity.Entry{}}
	since := time.Now().UTC().Add(-24 * time.Hour)
	const where = ` FROM kvisior_violations WHERE cluster_id=$1 AND vtype='block-policy' AND ts >= $2 AND ($3='' OR rule_id=$3) AND (NOT $4 OR data->>'alert'='true')`
	if err := c.s.pool.QueryRow(ctx, "SELECT count(*)"+where, c.id, since, policy, alerts).Scan(&page.Total); err != nil {
		return page, err
	}
	rows, err := c.s.pool.Query(ctx, "SELECT id,data"+where+" AND ($5::bigint=0 OR id<$5) ORDER BY id DESC LIMIT $6", c.id, since, policy, alerts, before, limit+1)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return page, err
		}
		if len(page.Items) == limit {
			page.Next = page.Items[limit-1].ID
			break
		}
		var e activity.Entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return page, err
		}
		e.ID = id
		page.Items = append(page.Items, e)
	}
	return page, rows.Err()
}

func (c *Scoped) PolicyActivitySummary(ctx context.Context) (activity.Summary, error) {
	var out activity.Summary
	start := time.Now().UTC().Add(-24 * time.Hour)
	rows, err := c.s.pool.Query(ctx, `SELECT floor(extract(epoch FROM (ts - $2::timestamptz))/3600)::int, count(*)
		FROM kvisior_violations WHERE cluster_id=$1 AND vtype='block-policy'
		AND ts >= $2 AND ts < $2 + interval '24 hours' GROUP BY 1`, c.id, start)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var hour int
		var hits int64
		if err := rows.Scan(&hour, &hits); err != nil {
			return out, err
		}
		if hour >= 0 && hour < len(out.Hours) {
			out.Hours[hour] = hits
			out.Total += hits
		}
	}
	return out, rows.Err()
}
