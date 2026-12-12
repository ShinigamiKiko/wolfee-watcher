package auditengine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/pkg/auditrules"
)

// NewPolicyEngine records only policy-selected metadata. Journal browsing reads the
// kube-apiserver files independently and never goes through the policy engine.
func NewPolicyEngine(st *store.Store, pub hub.Publisher) *Engine {
	e := New(st, pub)
	e.policyHistoryOnly = true
	return e
}

func (e *Engine) EvaluateSelected(ctx context.Context, cluster, kind string, raws []json.RawMessage) error {
	return e.evaluateRaw(ctx, cluster, kind, raws, true)
}

func (e *Engine) evaluateRaw(ctx context.Context, cluster, kind string, raws []json.RawMessage, selected bool) error {
	records := make([]LogRecord, len(raws))
	for i, raw := range raws {
		rec := &records[i]
		if kind == "events" {
			// The edge sends a flat event for both admission and the log reader.
			// Only a log record can reference an earlier admission decision.
			var flat struct {
				auditrules.Event
				UIDRef       string `json:"eventUid"`
				OutcomeKnown *bool  `json:"outcomeKnown"`
			}
			if err := json.Unmarshal(raw, &flat); err != nil {
				return err
			}
			rec.Event = flat.Event
			if flat.Source == "audit-log" {
				rec.EventUID = flat.UIDRef
				if flat.OutcomeKnown != nil && !*flat.OutcomeKnown {
					rec.Event.Allowed = nil
				}
				if flat.StatusCode == 101 {
					upgraded := true
					rec.Event.Allowed = &upgraded
				}
			}
		} else if err := json.Unmarshal(raw, rec); err != nil {
			return err
		}
		if rec.Event.ID == "" && rec.Event.AuditID == "" && rec.EventUID == "" {
			rec.Event.ID = fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
		}
	}
	return e.evaluateFindings(ctx, cluster, records, kind == "events", selected)
}

func (e *Engine) evaluateFindings(ctx context.Context, cluster string, records []LogRecord, admission, accepted bool) error {
	if err := e.ensureRules(ctx); err != nil {
		return err
	}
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
	cutoff := time.Now().Add(-store.AuditRetention())
	for _, rec := range records {
		ev := rec.Event
		if ev.Timestamp.IsZero() {
			ev.Timestamp = time.Now().UTC()
		}
		if ev.Timestamp.Before(cutoff) {
			continue
		}
		sanitize(&ev)
		selected := !rec.BlockHitsOnly && (accepted || selection.Includes(&ev))
		key := "admission:" + ev.ID
		fromLog := !admission || ev.Source == "audit-log"
		if !fromLog {
			ev.Allowed = nil
			ev.StatusCode = 0
		} else {
			if ev.AuditID == "" && rec.EventUID == "" {
				ev.AuditID = ev.ID
			}
			if rec.EventUID != "" {
				ev.ID = clean(rec.EventUID)
				key = "admission:" + ev.ID
			} else {
				ev.Source = SourceAPILog
				ev.ID = apiLogEventID(&ev)
				key = "apilog:" + ev.ID
			}
			if len(rec.PolicyHits) > 0 {
				for j := range rec.PolicyHits {
					h := &rec.PolicyHits[j]
					h.Policy, h.Binding, h.Mode, h.Message = clean(h.Policy), clean(h.Binding), clean(h.Mode), clean(h.Message)
				}
				if err := scope.RecordPolicyHits(ctx, &ev, rec.PolicyHits); err != nil {
					return err
				}
			}
		}
		if !selected {
			continue
		}
		ev.ClientIP = auditrules.ClientIP(ev.SourceIPs, trusted)
		hits := e.matcher.Match(cluster, &ev, false)
		// Findings retain a reference to their source, not a copy of the input.
		evidence, err := json.Marshal(map[string]string{"eventId": ev.ID, "auditId": ev.AuditID})
		if err != nil {
			return err
		}
		ev.Commands = nil
		var events eventBuffer
		err = scope.WithAuditEvent(ctx, key, func(tx *store.Scoped, state *store.AuditState) error {
			if !state.Admitted {
				origin := store.AuditOriginAdmission
				if fromLog {
					origin = store.AuditOriginAPILog
				}
				// Only the normalized metadata selected by a policy reaches this history.
				// The full kube-apiserver record remains in the source file.
				metadata, err := json.Marshal(ev)
				if err != nil {
					return err
				}
				top, marked := topRule(hits)
				p := prepared{ev: &ev, raw: metadata, top: top, marked: marked}
				if err := writePolicyEvent(ctx, tx, cluster, origin, p, &events); err != nil {
					return err
				}
				state.Admitted = true
				state.Enriched = fromLog && ev.Allowed != nil
			} else if !fromLog {
				// Kafka admission may arrive after the direct log batch. Keep the
				// known outcome and add the admission metadata once.
				if err := e.mergeAdmission(ctx, tx, cluster, key, &ev, ev.Timestamp, &events); err != nil {
					return err
				}
			} else if !state.Enriched && ev.Allowed != nil {
				ok, err := e.enrich(ctx, tx, cluster, key, store.AuditEnrichment{
					EventUID: ev.ID, At: ev.Timestamp, AuditID: ev.AuditID, SourceIPs: ev.SourceIPs,
					ClientIP: ev.ClientIP, UserAgent: ev.UserAgent, Allowed: *ev.Allowed, StatusCode: ev.StatusCode,
					ResolveUnknown: true, CompletedAt: ev.CompletedAt,
				}, &events)
				if err != nil {
					return err
				}
				state.Enriched = ok
			}
			alerts, err := e.act(ctx, tx, cluster, key, &ev, evidence, hits, &events)
			if err != nil {
				return err
			}
			return tx.InsertAlerts(ctx, alerts)
		})
		if err != nil {
			return err
		}
		e.publish(events)
	}
	return nil
}
