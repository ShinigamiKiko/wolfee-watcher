package alerter

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/wolfee-watcher/pkg/mtls"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
	"github.com/wolfee-watcher/tracee-bridge/internal/matcher"
)

const ruleRefreshInterval = 30 * time.Second

const ruleStaleWarnAfter = 5 * time.Minute

const dedupTTL = 10 * time.Minute

const dedupMaxEntries = 20_000

const sourceTag = "tracee-bridge"

type Alerter struct {
	pool *pgxpool.Pool

	clusterNames alertspkg.ClusterNameCache

	mu    sync.RWMutex
	rules []matcher.Rule

	lastRefreshOK atomic.Int64

	dedupMu sync.Mutex
	dedup   map[string]time.Time
}

func New(ctx context.Context, pool *pgxpool.Pool) *Alerter {
	a := &Alerter{
		pool: pool,

		dedup: make(map[string]time.Time),
	}

	if pool == nil {
		return a
	}
	if err := a.refresh(ctx); err != nil {
		slog.Error("rules_load_failed", "component", "tracee-bridge/alerter", "error", err)
	} else {
		slog.Info("rules_loaded", "component", "tracee-bridge/alerter", "rules", a.RuleCount())
	}
	go a.refreshLoop(ctx)
	go a.dedupSweepLoop(ctx)
	return a
}

func (a *Alerter) Ready() bool { return a.lastRefreshOK.Load() != 0 }

func (a *Alerter) RuleCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.rules)
}

func (a *Alerter) Evaluate(ctx context.Context, ev *mapper.UIEvent, sourceID string) error {
	a.mu.RLock()
	rules := a.rules
	a.mu.RUnlock()
	if len(rules) == 0 || ev == nil {
		return nil
	}
	me := matcher.Event{
		Syscall:   ev.Syscall,
		Category:  ev.Category,
		Namespace: ev.Namespace,
		Pod:       ev.Pod,
		Process:   ev.Process,
		Execpath:  ev.Execpath,
		Cmdline:   ev.Cmdline,
		Args:      ev.Args,
	}
	for _, r := range rules {
		if !matcher.Matches(me, r) {
			continue
		}
		fp := eventFingerprint(r.ID, ev)
		if a.seen(fp, ev.Ts) {
			continue
		}
		name := alertName(r)
		ns := ev.Namespace
		if ns == "" {
			ns = "—"
		}
		pod := ev.Pod
		if pod == "" {
			pod = "—"
		}
		detType := r.DetType
		if detType == "" {
			detType = "Syscall"
		}

		payload, _ := json.Marshal(ev)
		al := alertspkg.AlertLog{
			Timestamp:   ev.Ts,
			DetType:     detType,
			Source:      sourceTag,
			RuleID:      r.ID,
			RuleName:    name,
			Severity:    alertSeverity(r, ev),
			Namespace:   ns,
			Target:      pod,
			Syscall:     ev.Syscall,
			Detail:      ev.Cmdline,
			Persist:     true,
			Fingerprint: fp,
			Data:        payload,
		}
		deliveryID := fmt.Sprintf("%x", sha256.Sum256([]byte(sourceID+"\x00"+r.ID)))
		tag, err := a.pool.Exec(ctx, `INSERT INTO alerts
 (cluster_id,ts,source,det_type,rule_id,rule_name,severity,namespace,target,syscall,detail,fingerprint,data,source_delivery_id)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14 WHERE EXISTS (SELECT 1 FROM runtime_policies WHERE enabled AND alert_only AND id=$5 AND COALESCE(active_from,updated_at) <= $2)
 ON CONFLICT(cluster_id,source_delivery_id) WHERE source_delivery_id IS NOT NULL DO NOTHING`,
			mtls.ClusterID(), al.Timestamp, al.Source, al.DetType, al.RuleID, al.RuleName, al.Severity, al.Namespace, al.Target, al.Syscall, al.Detail, al.Fingerprint, al.Data, deliveryID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			a.dedupMu.Lock()
			a.dedup[fp] = ev.Ts
			a.dedupMu.Unlock()
			al.ClusterID = mtls.ClusterID()
			al.ClusterName = a.clusterNames.Resolve(ctx, a.pool, al.ClusterID)
			alertspkg.LogSecurityAlert(ctx, "tracee-bridge/alert", al)
		}
	}
	return nil
}

func eventFingerprint(ruleID string, ev *mapper.UIEvent) string {
	return strings.Join([]string{"rt", ruleID, ev.Node, ev.Namespace, ev.Pod, ev.Syscall}, "|")
}

func alertName(r matcher.Rule) string {
	if name := strings.TrimSpace(r.Name); name != "" {
		return name
	}
	if r.DetType == "Binary" && r.ProcessFilter != "" {
		return "Binary: " + r.ProcessFilter
	}
	if r.Syscall != "" && r.Syscall != "*" {
		prefix := "Syscall"
		switch r.DetType {
		case "LSM", "Tracepoint":
			prefix = r.DetType
		}
		return prefix + ": " + r.Syscall
	}
	return r.ID
}

func alertSeverity(r matcher.Rule, ev *mapper.UIEvent) string {
	if severity := strings.TrimSpace(r.Sev); severity != "" {
		return strings.ToUpper(severity)
	}
	if ev == nil {
		return ""
	}
	return strings.ToUpper(strings.TrimSpace(ev.Severity))
}

func (a *Alerter) seen(fp string, ts time.Time) bool {
	a.dedupMu.Lock()
	defer a.dedupMu.Unlock()
	previous, ok := a.dedup[fp]
	return ok && !ts.Before(previous) && ts.Sub(previous) < dedupTTL
}

func (a *Alerter) refreshLoop(ctx context.Context) {
	t := time.NewTicker(ruleRefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := a.refresh(ctx); err != nil {
				a.reportStaleRules(err)
			}
		}
	}
}

func (a *Alerter) reportStaleRules(err error) {
	stale := a.StaleFor()
	if stale < ruleStaleWarnAfter {
		slog.Error("rules_refresh_failed", "component", "tracee-bridge/alerter", "error", err)
		return
	}
	slog.Error("policy_snapshot_stale",
		"component", "tracee-bridge/alerter",
		"stale_for", stale.Truncate(time.Second).String(),
		"rules", a.RuleCount(),
		"error", err,
		"impact", "disabled_or_deleted_policies_still_alerting")
}

func (a *Alerter) refresh(ctx context.Context) error {
	loadCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := a.pool.Query(loadCtx, `
		SELECT data FROM runtime_policies
		WHERE alert_only = TRUE
		  AND enabled    = TRUE
		  AND (det_type IS NULL OR det_type IN ('', 'Runtime', 'Syscall', 'Binary', 'LSM', 'Tracepoint'))`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var fresh []matcher.Rule
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var r matcher.Rule
		if err := json.Unmarshal(raw, &r); err != nil {
			continue
		}
		fresh = append(fresh, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	a.mu.Lock()
	prevCount := len(a.rules)
	a.rules = fresh
	a.mu.Unlock()

	a.lastRefreshOK.Store(time.Now().UnixNano())
	if prevCount != len(fresh) {
		slog.Info("rules_changed", "component", "tracee-bridge/alerter", "before", prevCount, "after", len(fresh))
	}
	return nil
}

func (a *Alerter) StaleFor() time.Duration {
	if a == nil {
		return 0
	}
	last := a.lastRefreshOK.Load()
	if last == 0 {
		return 0
	}
	return time.Since(time.Unix(0, last))
}

func (a *Alerter) dedupSweepLoop(ctx context.Context) {
	t := time.NewTicker(dedupTTL)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.sweep()
		}
	}
}

func (a *Alerter) sweep() {
	a.dedupMu.Lock()
	defer a.dedupMu.Unlock()
	cutoff := time.Now().Add(-dedupTTL)
	for fp, ts := range a.dedup {
		if ts.Before(cutoff) {
			delete(a.dedup, fp)
		}
	}
	if len(a.dedup) > dedupMaxEntries {
		a.dedup = make(map[string]time.Time)
	}
}
