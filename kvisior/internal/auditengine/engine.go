package auditengine

import (
	"context"
	"fmt"
	"github.com/wolfee-watcher/kvisior/internal/blockpolicy/activity"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/pkg/auditrules"
)

const (
	refreshInterval = 15 * time.Second
	alertSource     = "sentry-audit"
	alertDetType    = "Audit"
	SourceAPILog    = "apiserver-log"
	sourceInformer  = "kubernetes-informer"
)

var sevRank = map[string]int{
	auditrules.SevCritical: 4,
	auditrules.SevHigh:     3,
	auditrules.SevMedium:   2,
	auditrules.SevLow:      1,
}

type LogRecord struct {
	BlockHitsOnly bool             `json:"blockHitsOnly,omitempty"`
	PolicyHits    []activity.Hit   `json:"blockPolicyHits,omitempty"`
	EventUID      string           `json:"eventUid,omitempty"`
	Event         auditrules.Event `json:"event"`
}

type Engine struct {
	policyHistoryOnly bool
	matcher           *auditrules.Matcher
	store             *store.Store
	hub               hub.Publisher
	mu                sync.Mutex
	stamp             string
	loaded            bool
	loadMu            sync.Mutex
	proxyMu           sync.Mutex
	proxies           map[string]trustedProxies
	started           time.Time
}

type trustedProxies struct {
	networks []*net.IPNet
	until    time.Time
}

const trustedProxiesRefresh = 30 * time.Second

func New(st *store.Store, pub hub.Publisher) *Engine {
	return &Engine{matcher: auditrules.NewMatcher(), store: st, hub: pub, proxies: map[string]trustedProxies{}, started: time.Now()}
}

func (e *Engine) trusted(ctx context.Context, cluster string) ([]*net.IPNet, error) {
	e.proxyMu.Lock()
	cached, ok := e.proxies[cluster]
	e.proxyMu.Unlock()
	if ok && time.Now().Before(cached.until) {
		return cached.networks, nil
	}
	settings, err := e.store.Cluster(cluster).AuditTrustedProxies(ctx)
	if err != nil {
		return nil, fmt.Errorf("audit trusted proxies: %w", err)
	}
	networks, err := trustedProxyNetworks(settings)
	if err != nil {
		slog.Warn("audit_trusted_proxies_invalid",
			"component", "kvisior/audit",
			"cluster", cluster, "error", err)
		networks = nil
	}
	e.proxyMu.Lock()
	e.proxies[cluster] = trustedProxies{networks: networks, until: time.Now().Add(trustedProxiesRefresh)}
	e.proxyMu.Unlock()
	return networks, nil
}

func trustedProxyNetworks(settings store.AuditProxySettings) ([]*net.IPNet, error) {
	if !settings.HeadersSanitized {
		return nil, nil
	}
	return auditrules.ParseProxies(settings.Proxies)
}

type eventBuffer []hub.Event

func (b *eventBuffer) Publish(ev hub.Event) { *b = append(*b, ev) }

func (e *Engine) publish(events eventBuffer) {
	if e.hub != nil {
		for _, ev := range events {
			e.hub.Publish(ev)
		}
	}
}

func (e *Engine) Reload(ctx context.Context) error {
	if e.store == nil {
		return nil
	}
	stamp, err := e.store.AuditRulesStamp(ctx)
	if err != nil {
		return err
	}
	rules, err := e.store.ListAuditRules(ctx)
	if err != nil {
		return err
	}
	e.matcher.Replace(rules)
	e.mu.Lock()
	changed := e.stamp != stamp
	e.stamp = stamp
	e.loaded = true
	e.mu.Unlock()
	if changed {
		slog.Info("audit_rules_loaded",
			"component", "kvisior/audit",
			"rules", len(rules),
			"active", e.matcher.Len())
	}
	return nil
}

func (e *Engine) ensureRules(ctx context.Context) error {
	if e.store == nil {
		return fmt.Errorf("audit store unavailable")
	}
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	e.mu.Lock()
	loaded := e.loaded
	e.mu.Unlock()
	if loaded {
		return nil
	}
	return e.Reload(ctx)
}

func (e *Engine) Run(ctx context.Context) {
	if e.store == nil {
		return
	}
	if err := e.Reload(ctx); err != nil {
		slog.Warn("audit_rules_load_failed", "component", "kvisior/audit", "error", err)
	}
	t := time.NewTicker(refreshInterval)
	defer t.Stop()
	sweep := time.NewTicker(pendingSweep)
	defer sweep.Stop()
	go e.runRollups(ctx)
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweep.C:
			if e.policyHistoryOnly {
				continue
			}
			if n, err := e.MaterializePending(ctx, PendingGrace); err != nil {
				slog.Warn("audit_pending_materialize_failed", "component", "kvisior/audit", "error", err)
			} else if n > 0 {
				slog.Info("audit_pending_materialized", "component", "kvisior/audit", "events", n)
			}
		case <-t.C:
			stamp, err := e.store.AuditRulesStamp(ctx)
			if err == nil {
				e.mu.Lock()
				same := stamp == e.stamp
				e.mu.Unlock()
				if same {
					failures = 0
					continue
				}
				err = e.Reload(ctx)
			}
			if err != nil {
				failures++
				if failures == 1 || failures%20 == 0 {
					slog.Warn("audit_rules_refresh_failed",
						"component", "kvisior/audit",
						"consecutive", failures,
						"error", err)
				}
				continue
			}
			failures = 0
		}
	}
}
