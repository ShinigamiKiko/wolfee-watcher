package auditengine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/pkg/auditrules"
)

type prepared struct {
	ev     *auditrules.Event
	raw    json.RawMessage
	hits   []auditrules.Rule
	top    auditrules.Rule
	marked bool
}

func (e *Engine) prepare(cluster string, ev *auditrules.Event, raw json.RawMessage) prepared {
	if ev.ID == "" {
		ev.ID = fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	raw, _ = json.Marshal(ev)
	p := prepared{ev: ev, raw: raw, hits: e.matcher.Match(cluster, ev, false)}
	p.top, p.marked = topRule(p.hits)
	return p
}

func (e *Engine) persist(ctx context.Context, scoped *store.Scoped, cluster, origin, key string, p prepared, pub hub.Publisher) error {
	if err := writePolicyEvent(ctx, scoped, cluster, origin, p, pub); err != nil {
		return err
	}
	alerts, err := e.act(ctx, scoped, cluster, key, p.ev, p.raw, p.hits, pub)
	if err != nil {
		return err
	}
	if err = scoped.InsertAlerts(ctx, alerts); err != nil {
		return fmt.Errorf("audit alerts: %w", err)
	}
	return nil
}

func writePolicyEvent(ctx context.Context, scoped *store.Scoped, cluster, origin string, p prepared, pub hub.Publisher) error {
	it := store.AuditEventInsert{Raw: p.raw, Event: p.ev, Origin: origin}
	if p.marked {
		it.RuleID, it.Sev = p.top.ID, strings.ToUpper(p.top.Severity)
	}
	items := []store.AuditEventInsert{it}
	if err := scoped.InsertAuditEvents(ctx, items); err != nil {
		return fmt.Errorf("audit events: %w", err)
	}
	if !items[0].Silenced {
		pub.Publish(hub.Event{Cluster: cluster, Type: "audit_event", Data: withRule(p.raw, p.top, p.marked)})
	}
	return nil
}

func clean(s string) string {
	if strings.IndexByte(s, 0) < 0 {
		return s
	}
	return strings.ReplaceAll(s, "\x00", "пїЅ")
}

func cleanAll(list []string) {
	for i := range list {
		list[i] = clean(list[i])
	}
}

func sanitize(ev *auditrules.Event) {
	for _, s := range []*string{
		&ev.ID, &ev.User, &ev.ImpersonatedUser, &ev.ServiceAccount, &ev.UserAgent, &ev.Kind, &ev.Resource, &ev.WebhookType,
		&ev.Namespace, &ev.Name, &ev.UID, &ev.ResourceVersion, &ev.PrevResourceVersion, &ev.Source, &ev.Container, &ev.AuditID,
	} {
		*s = clean(*s)
	}
	cleanAll(ev.Groups)
	cleanAll(ev.ImpersonatedGroups)
	cleanAll(ev.SourceIPs)
	cleanAll(ev.Commands)
}

func rejected(err error, cluster, key string) bool {
	if !store.IsDataError(err) {
		return false
	}
	slog.Error("audit_event_rejected",
		"component", "kvisior/audit",
		"cluster", cluster, "event", key, "error", err)
	return true
}

func (e *Engine) IngestEvents(ctx context.Context, cluster string, raws []json.RawMessage) error {
	return e.ingestEvents(ctx, cluster, raws, false)
}

func (e *Engine) IngestAcceptedEvents(ctx context.Context, cluster string, raws []json.RawMessage) error {
	return e.ingestEvents(ctx, cluster, raws, true)
}

func (e *Engine) ingestEvents(ctx context.Context, cluster string, raws []json.RawMessage, accepted bool) error {
	if e.policyHistoryOnly {
		return e.evaluateRaw(ctx, cluster, "events", raws, accepted)
	}
	if err := e.ensureRules(ctx); err != nil {
		return err
	}
	e.store.EnsureClusterCached(cluster)
	type item struct {
		key       string
		p         prepared
		candidate auditrules.Event
	}
	items := make([]item, 0, len(raws))
	keys := make([]string, 0, len(raws))
	scope := e.store.Cluster(cluster)
	var selection store.AuditSelection
	selectionLoaded := false
	trusted, err := e.trusted(ctx, cluster)
	if err != nil {
		return err
	}
	for _, raw := range raws {
		ev := &auditrules.Event{}
		if err := json.Unmarshal(raw, ev); err != nil {
			slog.Warn("audit_event_unreadable", "component", "kvisior/audit", "error", err)
			continue
		}
		candidate := *ev
		sanitize(ev)
		ev.ClientIP = auditrules.ClientIP(ev.SourceIPs, trusted)
		ev.Allowed = nil
		ev.StatusCode = 0
		p := e.prepare(cluster, ev, raw)
		if ev.Timestamp.Before(time.Now().Add(-store.AuditRetention())) {
			continue
		}
		key := "admission:" + ev.ID
		items = append(items, item{key: key, p: p, candidate: candidate})
		keys = append(keys, key)
	}
	progress, err := scope.AuditProgress(ctx, keys)
	if err != nil {
		return err
	}
	for _, it := range items {
		if done := progress[it.key]; done.Admitted && (done.Enriched || !done.Pending) {
			continue
		}
		if !accepted {
			if !selectionLoaded {
				selection, err = scope.AuditSelection(ctx)
				if err != nil {
					return err
				}
				selectionLoaded = true
			}
			if !selection.Includes(&it.candidate) {
				continue
			}
		}
		key, p, ev := it.key, it.p, it.p.ev
		var events eventBuffer
		err := scope.WithAuditEvent(ctx, key, func(scoped *store.Scoped, state *store.AuditState) error {
			if !state.Admitted {
				var err error
				state.Admitted, state.Enriched, err = scoped.ExistingAuditEvent(ctx, ev.ID, ev.Timestamp)
				if err != nil {
					return err
				}
				if !state.Admitted && ev.Source == sourceInformer && store.AuditInformerResource(ev.Resource) {
					twins, err := objectTwins(ctx, scoped, ev)
					if err != nil {
						return err
					}
					if match, ok := logTwin(ev, twins); ok {
						if err := scoped.MergeAuditObjectMeta(ctx, match.uid, ev.Timestamp, map[string]string{
							"uid": ev.UID, "resourceVersion": ev.ResourceVersion,
							"prevResourceVersion": ev.PrevResourceVersion, "webhookType": ev.WebhookType,
							"attribution": match.attribution(),
						}); err != nil {
							return fmt.Errorf("audit twin merge: %w", err)
						}
						if attribution := match.attribution(); attribution != "" {
							if data, err := json.Marshal(map[string]string{"id": match.uid, "attribution": attribution}); err == nil {
								events.Publish(hub.Event{Cluster: cluster, Type: "audit_event_update", Data: data})
							}
						}
						state.Admitted = true
						return nil
					}
				}
				if !state.Admitted {
					if err = e.persist(ctx, scoped, cluster, store.AuditOriginAdmission, key, p, &events); err != nil {
						return err
					}
					state.Admitted = true
				}
			}
			if state.Pending != nil && state.Pending.Materialized {
				if err := e.mergeAdmission(ctx, scoped, cluster, key, ev, state.Pending.At, &events); err != nil {
					return err
				}
				state.Enriched = true
				state.Pending = nil
				return nil
			}
			if state.Pending != nil && !state.Enriched {
				en := *state.Pending
				en.At = ev.Timestamp
				ok, err := e.enrich(ctx, scoped, cluster, key, en, &events)
				if err != nil {
					return err
				}
				if ok {
					state.Enriched = true
					state.Pending = nil
				}
			}
			return nil
		})
		if err != nil {
			if rejected(err, cluster, key) {
				continue
			}
			return err
		}
		e.publish(events)
	}
	return nil
}

func (e *Engine) enrich(ctx context.Context, scoped *store.Scoped, cluster, key string, en store.AuditEnrichment, pub hub.Publisher) (bool, error) {
	row, ok, err := scoped.EnrichAuditEvent(ctx, en)
	if err != nil {
		return false, fmt.Errorf("audit enrichment: %w", err)
	}
	if !ok {
		return false, nil
	}
	ev := &auditrules.Event{}
	if err := json.Unmarshal(row.Data, ev); err != nil {
		return false, fmt.Errorf("decode stored audit event: %w", err)
	}
	if row.RuleID != "" {
		if err := scoped.AttachAuditViolationSource(ctx, en.EventUID, ev.SourceIP(), en.User, row.Data); err != nil {
			return true, fmt.Errorf("audit violation source: %w", err)
		}
	}
	if err := scoped.AttachAuditAlertActor(ctx, en.EventUID, row.Ts, en.User, row.Data); err != nil {
		slog.Warn("audit_alert_actor_not_updated",
			"component", "kvisior/audit",
			"cluster", cluster, "event", en.EventUID, "error", err)
	}
	hits := e.matcher.Match(cluster, ev, false)
	update := map[string]any{
		"id": en.EventUID, "sourceIPs": en.SourceIPs, "clientIP": en.ClientIP, "userAgent": en.UserAgent,
		"statusCode": en.StatusCode, "allowed": en.Allowed, "auditID": en.AuditID,
	}
	if en.User != "" {
		update["user"], update["groups"], update["serviceAccount"] = en.User, en.Groups, ""
		if en.ImpersonatedUser != "" {
			update["impersonatedUser"], update["impersonatedGroups"] = en.ImpersonatedUser, en.ImpersonatedGroups
		}
		if en.Attribution != "" {
			update["attribution"] = en.Attribution
		}
	}
	if top, marked := topRule(hits); marked && sevRank[top.Severity] > sevRank[strings.ToLower(row.Sev)] {
		sev := strings.ToUpper(top.Severity)
		if err := scoped.MarkAuditEventRule(ctx, row, en.EventUID, top.ID, sev); err != nil {
			return true, fmt.Errorf("audit event mark: %w", err)
		}
		update["ruleId"], update["ruleName"], update["sev"] = top.ID, top.Name, sev
	}
	publishUpdate(pub, cluster, en.EventUID, row, update)
	alerts, err := e.act(ctx, scoped, cluster, key, ev, row.Data, hits, pub)
	if err != nil {
		return true, err
	}
	if err := scoped.InsertAlerts(ctx, alerts); err != nil {
		return true, fmt.Errorf("audit alerts: %w", err)
	}
	return true, nil
}

func (e *Engine) IngestLog(ctx context.Context, cluster string, records []LogRecord) error {
	return e.ingestLog(ctx, cluster, records, false)
}

func (e *Engine) IngestAcceptedLog(ctx context.Context, cluster string, records []LogRecord) error {
	return e.ingestLog(ctx, cluster, records, true)
}

func (e *Engine) ingestLog(ctx context.Context, cluster string, records []LogRecord, accepted bool) error {
	if e.policyHistoryOnly {
		return e.evaluateFindings(ctx, cluster, records, false, accepted)
	}
	if err := e.ensureRules(ctx); err != nil {
		return err
	}
	e.store.EnsureClusterCached(cluster)
	type item struct {
		key     string
		legacy  string
		rec     *LogRecord
		p       prepared
		watched bool
	}
	enrichment := func(uid string, ev *auditrules.Event, actor bool) store.AuditEnrichment {
		en := store.AuditEnrichment{
			EventUID: uid, SourceIPs: ev.SourceIPs, ClientIP: ev.ClientIP, UserAgent: ev.UserAgent, AuditID: ev.AuditID,
			StatusCode: ev.StatusCode, Allowed: ev.IsAllowed(), At: ev.Timestamp,
		}
		if actor {
			en.User, en.Groups = ev.User, ev.Groups
			en.ImpersonatedUser, en.ImpersonatedGroups = ev.ImpersonatedUser, ev.ImpersonatedGroups
		}
		return en
	}
	items := make([]item, 0, len(records))
	keys := make([]string, 0, len(records))
	scope := e.store.Cluster(cluster)
	var selection store.AuditSelection
	if !accepted {
		var err error
		selection, err = scope.AuditSelection(ctx)
		if err != nil {
			return err
		}
	}
	trusted, err := e.trusted(ctx, cluster)
	if err != nil {
		return err
	}
	for i := range records {
		record := records[i]
		rec := &record
		ev := &rec.Event
		if !ev.Timestamp.IsZero() && ev.Timestamp.Before(time.Now().Add(-store.AuditRetention())) {
			continue
		}
		selected := !rec.BlockHitsOnly && (accepted || selection.Includes(ev))
		if !selected && len(rec.PolicyHits) == 0 {
			continue
		}
		sanitize(ev)
		rec.EventUID = clean(rec.EventUID)
		if rec.EventUID == "" && ev.AuditID == "" {
			ev.AuditID = ev.ID
		}
		if len(rec.PolicyHits) > 0 {
			for j := range rec.PolicyHits {
				h := &rec.PolicyHits[j]
				h.Policy, h.Binding, h.Mode, h.Message = clean(h.Policy), clean(h.Binding), clean(h.Mode), clean(h.Message)
			}
			if err := scope.RecordPolicyHits(ctx, ev, rec.PolicyHits); err != nil {
				if !store.IsDataError(err) {
					return err
				}
				// The failed transaction rolled back. Isolate a bad hit without losing its siblings.
				for j := range rec.PolicyHits {
					if err := scope.RecordPolicyHits(ctx, ev, rec.PolicyHits[j:j+1]); err != nil && !rejected(err, cluster, ev.AuditID) {
						return err
					}
				}
			}
		}
		if !selected {
			continue
		}
		ev.ClientIP = auditrules.ClientIP(ev.SourceIPs, trusted)
		it := item{rec: rec, key: "admission:" + rec.EventUID}
		if rec.EventUID == "" {
			it.watched = ev.IsAllowed() && !ev.Unchanged && store.AuditInformerResource(ev.Resource)
			ev.Source = SourceAPILog
			if ev.AuditID != "" && ev.Timestamp.Before(e.started) {
				it.legacy = "apilog:" + ev.AuditID
			}
			ev.ID = apiLogEventID(ev)
			raw, err := json.Marshal(ev)
			if err != nil {
				slog.Warn("audit_event_unreadable", "component", "kvisior/audit", "error", err)
				continue
			}
			it.p = e.prepare(cluster, ev, raw)
			it.key = "apilog:" + ev.ID
		}
		items = append(items, it)
		keys = append(keys, it.key)
		if it.legacy != "" {
			keys = append(keys, it.legacy)
		}
	}
	progress, err := scope.AuditProgress(ctx, keys)
	if err != nil {
		return err
	}
	for _, it := range items {
		key, rec, ev := it.key, it.rec, &it.rec.Event
		done := progress[key]
		if it.legacy != "" && progress[it.legacy].Admitted {
			continue
		}
		var events eventBuffer
		var err error
		if rec.EventUID == "" {
			if done.Admitted {
				continue
			}
			p := it.p
			err = scope.WithAuditEvent(ctx, key, func(scoped *store.Scoped, state *store.AuditState) error {
				if state.Admitted {
					return nil
				}
				if it.watched {
					twins, err := objectTwins(ctx, scoped, ev)
					if err != nil {
						return err
					}
					if match, ok := informerTwin(ev, twins); ok {
						en := enrichment(match.uid, ev, true)
						en.Attribution = match.attribution()
						merged, err := e.enrich(ctx, scoped, cluster, "admission:"+match.uid, en, &events)
						if err != nil {
							return err
						}
						if merged {
							state.Admitted = true
							return nil
						}
					}
				}
				if err := e.persist(ctx, scoped, cluster, store.AuditOriginAPILog, key, p, &events); err != nil {
					return err
				}
				state.Admitted = true
				return nil
			})
		} else {
			if done.Enriched || (done.Pending && !done.Admitted) {
				continue
			}
			en := enrichment(rec.EventUID, ev, ev.ImpersonatedUser != "")
			err = scope.WithAuditEvent(ctx, key, func(scoped *store.Scoped, state *store.AuditState) error {
				if state.Enriched || (state.Pending != nil && state.Pending.Materialized) {
					return nil
				}
				if !state.Admitted {
					var err error
					state.Admitted, state.Enriched, err = scoped.ExistingAuditEvent(ctx, rec.EventUID, ev.Timestamp)
					if err != nil {
						return err
					}
					if state.Enriched {
						return nil
					}
				}
				if !state.Admitted {
					logged := *ev
					en.Event = &logged
					en.PolicySelected = true
					state.Pending = &en
					return nil
				}
				ok, err := e.enrich(ctx, scoped, cluster, key, en, &events)
				if err != nil {
					return err
				}
				state.Enriched = ok
				if ok {
					state.Pending = nil
				} else {
					state.Pending = &en
				}
				return nil
			})
		}
		if err != nil {
			if rejected(err, cluster, key) {
				continue
			}
			return err
		}
		e.publish(events)
	}
	return nil
}
