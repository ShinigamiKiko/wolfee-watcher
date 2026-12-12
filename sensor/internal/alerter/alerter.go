package alerter

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/pkg/env"

	"github.com/wolfee-watcher/sensor/internal/collector"
)

const (
	ruleStaleWarnAfter  = 5 * time.Minute
	ruleRefreshInterval = 30 * time.Second
	evalInterval        = 60 * time.Second
	dedupTTL            = 10 * time.Minute
	dedupMaxEntries     = 20_000
	sourceTag           = "sensor"
)

var systemNS = map[string]bool{
	"kube-system":      true,
	"kube-public":      true,
	"kube-node-lease":  true,
	"calico-system":    true,
	"calico-apiserver": true,
	"cilium":           true,
	"cert-manager":     true,
}

type SnapshotProvider interface {
	GetSnapshot() *collector.Snapshot
}

type deployRule struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	AlertOnly    bool     `json:"alertOnly"`
	DetType      string   `json:"detType"`
	Sev          string   `json:"sev"`
	Namespace    string   `json:"namespace"`
	DeployChecks []string `json:"deployChecks"`
}

type Alerter struct {
	ruleChanges chan struct{}
	recheck     chan struct{}
	fetcher     *alertspkg.RuleFetcher
	snap        SnapshotProvider
	fwd         *alertspkg.Forwarder

	mu    sync.RWMutex
	rules []deployRule

	lastRefreshOK atomic.Int64
	started       time.Time
	alertsLost    atomic.Int64

	dedupMu sync.Mutex
	dedup   map[string]time.Time
}

func New(ctx context.Context, snap SnapshotProvider) (*Alerter, error) {
	a := &Alerter{
		ruleChanges: make(chan struct{}, 1),
		recheck:     make(chan struct{}, 1),
		fetcher:     alertspkg.NewRuleFetcher("Deploy"),
		snap:        snap,
		started:     time.Now(),
		dedup:       make(map[string]time.Time),
	}
	if a.fetcher == nil || snap == nil {
		slog.Warn("alerting_disabled", "component", "sensor/alerter", "reason", "KVISIOR_URL not set")
		return a, nil
	}
	if dir := strings.TrimSpace(os.Getenv("DELIVERY_SPOOL_DIR")); dir != "" {
		limit := env.Int("SENSOR_ALERT_SPOOL_MAX_BYTES", 256<<20)
		fwd, err := alertspkg.NewDurableForwarder(ctx, filepath.Join(dir, "sensor-alerts"), int64(limit))
		if err != nil {
			return nil, err
		}
		a.fwd = fwd
	} else {
		slog.Warn("sensor_alerts_volatile", "reason", "DELIVERY_SPOOL_DIR unset")
		a.fwd = alertspkg.NewForwarder()
		a.fwd.OnDeliveryFailed(a.reportUndelivered)
	}
	if err := a.refresh(ctx); err != nil {
		slog.Error("rules_load_failed", "component", "sensor/alerter", "error", err)
	} else {
		slog.Info("rules_loaded", "component", "sensor/alerter", "rules", a.RuleCount())
	}
	go a.refreshLoop(ctx)
	go a.evalLoop(ctx)
	go a.dedupSweepLoop(ctx)
	return a, nil
}

func (a *Alerter) RuleCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.rules)
}

func (a *Alerter) Close() {
	a.fwd.Close()
}

func (a *Alerter) evalLoop(ctx context.Context) {
	var changes <-chan struct{}
	period := evalInterval
	if provider, ok := a.snap.(interface{ SnapshotChanges() <-chan struct{} }); ok {
		changes = provider.SnapshotChanges()
		// Re-evaluate long-lived findings when the deduplication window expires.
		if changes != nil {
			period = dedupTTL
		}
	}
	t := time.NewTicker(period)
	defer t.Stop()
	var retry <-chan time.Time
	a.runOnce()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-changes:
		case <-a.ruleChanges:
		case <-a.recheck:
			// A full disk or failed RAM delivery should not require a new
			// Kubernetes change to reconsider a still-present finding.
			if retry == nil {
				retry = time.After(15 * time.Second)
			}
			continue
		case <-retry:
			retry = nil
		}
		a.runOnce()
	}
}

// Reserve during local admission. Failure releases this exact reservation
// without disturbing a newer detection of the same fingerprint.
func (a *Alerter) reserve(fp string, now time.Time) bool {
	a.dedupMu.Lock()
	defer a.dedupMu.Unlock()
	if last, ok := a.dedup[fp]; ok && now.Sub(last) < dedupTTL {
		return false
	}
	a.dedup[fp] = now
	return true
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

func (a *Alerter) refresh(ctx context.Context) error {
	loadCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	policies, err := a.fetcher.Fetch(loadCtx)
	if err != nil {
		return err
	}
	var fresh []deployRule
	for _, raw := range policies {
		var r deployRule
		if err := json.Unmarshal(raw, &r); err != nil {
			continue
		}
		fresh = append(fresh, r)
	}
	a.mu.Lock()
	prevCount := len(a.rules)
	changed := !reflect.DeepEqual(a.rules, fresh)
	a.rules = fresh
	a.mu.Unlock()
	if changed {
		select {
		case a.ruleChanges <- struct{}{}:
		default:
		}
	}
	a.lastRefreshOK.Store(time.Now().UnixNano())
	if prevCount != len(fresh) {
		slog.Info("rules_changed", "component", "sensor/alerter", "before", prevCount, "after", len(fresh))
	}
	return nil
}

func (a *Alerter) StaleFor() time.Duration {
	if a == nil {
		return 0
	}
	last := a.lastRefreshOK.Load()
	if last == 0 {
		if !a.started.IsZero() && a.fetcher != nil {
			return time.Since(a.started)
		}
		return 0
	}
	return time.Since(time.Unix(0, last))
}

func (a *Alerter) reportStaleRules(err error) {
	stale := a.StaleFor()
	if stale < ruleStaleWarnAfter {
		slog.Error("rules_refresh_failed", "component", "sensor/alerter", "error", err)
		return
	}
	slog.Error("policy_snapshot_stale",
		"component", "sensor/alerter",
		"stale_for", stale.Truncate(time.Second).String(),
		"rules", a.RuleCount(),
		"error", err,
		"impact", "disabled_or_deleted_policies_still_alerting")
}

func (a *Alerter) reportUndelivered(batch []alertspkg.AlertLog) {
	for i := range batch {
		al := batch[i]
		a.dedupMu.Lock()
		if a.dedup[al.Fingerprint].Equal(al.Timestamp) {
			delete(a.dedup, al.Fingerprint)
		}
		a.dedupMu.Unlock()
		a.alertsLost.Add(1)
		slog.Error("alert_delivery_failed_no_fallback",
			"component", "sensor/alerter",
			"rule_id", al.RuleID,
			"delivery_id", al.DeliveryID,
			"rule", al.RuleName,
			"severity", al.Severity,
			"namespace", al.Namespace,
			"target", al.Target,
			"detail", al.Detail,
			"timestamp", al.Timestamp,
			"lost_total", a.alertsLost.Load())
	}
	select {
	case a.recheck <- struct{}{}:
	default:
	}
}

func (a *Alerter) AlertSpoolStatus() alertspkg.SpoolStatus {
	return a.fwd.SpoolStatus()
}

func (a *Alerter) Stats() (rules int, staleSec float64, buffered, capacity int, dropped, lost, unrecovered int64) {
	if a == nil {
		return 0, 0, 0, 0, 0, 0, 0
	}
	buffered, capacity, dropped, lost = a.fwd.QueueStats()
	return a.RuleCount(), a.StaleFor().Seconds(), buffered, capacity, dropped, lost, a.alertsLost.Load()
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
