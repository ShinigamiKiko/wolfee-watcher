package auditengine

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/pkg/auditrules"
)

func topRule(hits []auditrules.Rule) (auditrules.Rule, bool) {
	var best auditrules.Rule
	found := false
	for _, r := range hits {
		if !r.Enabled {
			continue
		}
		if !found || sevRank[r.Severity] > sevRank[best.Severity] {
			best, found = r, true
		}
	}
	return best, found
}

type violationEvent struct {
	Policy          string   `json:"policy"`
	RuleID          string   `json:"ruleId"`
	Sev             string   `json:"sev"`
	Check           string   `json:"check,omitempty"`
	Kind            string   `json:"kind"`
	Resource        string   `json:"resource"`
	WebhookType     string   `json:"webhookType,omitempty"`
	Namespace       string   `json:"ns"`
	Name            string   `json:"name"`
	User            string   `json:"user"`
	ServiceAccount  string   `json:"serviceAccount,omitempty"`
	Groups          []string `json:"groups,omitempty"`
	SourceIPs       []string `json:"sourceIPs,omitempty"`
	UserAgent       string   `json:"userAgent,omitempty"`
	Commands        []string `json:"commands,omitempty"`
	Container       string   `json:"container,omitempty"`
	Ports           []int32  `json:"ports,omitempty"`
	Timestamp       string   `json:"timestamp"`
	UID             string   `json:"uid,omitempty"`
	ResourceVersion string   `json:"resourceVersion,omitempty"`
	Source          string   `json:"source,omitempty"`
	EventID         string   `json:"eventId,omitempty"`
	Fingerprint     string   `json:"fingerprint"`
}

func fingerprint(cluster string, r auditrules.Rule, ev *auditrules.Event) string {
	return store.Fingerprint(cluster, r.ID, ev.Namespace, ev.Kind+"/"+ev.Resource+"/"+ev.Name+"/"+ev.User)
}

func objectText(ev *auditrules.Event) string {
	parts := []string{ev.Resource}
	if ev.Namespace != "" {
		parts = append(parts, ev.Namespace)
	}
	if ev.Name != "" {
		parts = append(parts, ev.Name)
	}
	return strings.Join(parts, "/")
}

func alertDetail(ev *auditrules.Event, r auditrules.Rule) string {
	detail := fmt.Sprintf("%s %s %s", ev.User, ev.Kind, objectText(ev))
	if ip := ev.SourceIP(); ip != "" {
		detail += " from " + ip
	}
	if len(ev.Commands) > 0 {
		detail += " command " + strings.Join(ev.Commands, " ")
	}
	if !ev.IsAllowed() {
		detail += " (denied)"
	}
	if r.Spec.AlertEvery == auditrules.AlertThreshold {
		detail += fmt.Sprintf(", %d times in %d min", r.Spec.ThN, r.Spec.ThMin)
	}
	return detail
}

func (e *Engine) act(ctx context.Context, scoped *store.Scoped, cluster, key string, ev *auditrules.Event, raw json.RawMessage, hits []auditrules.Rule, pub hub.Publisher) ([]store.IncomingAlert, error) {
	var alerts []store.IncomingAlert
	sort.Slice(hits, func(i, j int) bool { return hits[i].ID < hits[j].ID })
	for _, r := range hits {
		claimed, err := scoped.ClaimAuditRule(ctx, key, r.ID)
		if err != nil {
			return nil, err
		}
		if !claimed {
			continue
		}
		fp := fingerprint(cluster, r, ev)
		sev := strings.ToUpper(r.Severity)
		if r.Enabled {
			if err := scoped.WriteAuditViolation(ctx, store.AuditViolationWrite{
				RuleID: r.ID, RuleName: r.Name, Sev: sev,
				Kind: ev.Kind, Resource: ev.Resource, Namespace: ev.Namespace, Name: ev.Name,
				Actor: ev.User, SourceIP: ev.SourceIP(), Fingerprint: fp, Data: raw,
			}); err != nil {
				return alerts, fmt.Errorf("audit violation: %w", err)
			}
			v := violationEvent{
				Policy: r.Name, RuleID: r.ID, Sev: sev,
				Kind: ev.Kind, Resource: ev.Resource, WebhookType: ev.WebhookType,
				Namespace: ev.Namespace, Name: ev.Name, User: ev.User, ServiceAccount: ev.ServiceAccount,
				Groups: ev.Groups, SourceIPs: ev.SourceIPs, UserAgent: ev.UserAgent,
				Commands: ev.Commands, Container: ev.Container, Ports: ev.Ports,
				Timestamp: ev.Timestamp.UTC().Format(time.RFC3339Nano),
				UID:       ev.UID, ResourceVersion: ev.ResourceVersion, Source: ev.Source,
				EventID: ev.ID, Fingerprint: fp,
			}
			if r.Origin == auditrules.OriginBuiltin {
				v.Check = r.ID
			}
			if data, err := json.Marshal(v); err == nil {
				pub.Publish(hub.Event{Cluster: cluster, Type: "audit_violation", Data: data})
			}
		}
		fire := false
		if r.Alert {
			var err error
			fire, err = scoped.AuditThreshold(ctx, r)
			if err != nil {
				return nil, err
			}
		}
		if fire {
			ns, target := ev.Namespace, ev.Name
			if ns == "" {
				ns = "—"
			}
			if target == "" {
				target = ev.Resource
			}
			alerts = append(alerts, store.IncomingAlert{
				Timestamp: ev.Timestamp, Source: alertSource, DetType: alertDetType,
				RuleID: r.ID, RuleName: r.Name, Severity: sev,
				Namespace: ns, Target: target, Detail: alertDetail(ev, r),
				Fingerprint: "aud|" + store.Fingerprint(cluster, r.ID, key, ""), Data: raw,
			})
		}
	}
	return alerts, nil
}

func withRule(raw json.RawMessage, r auditrules.Rule, marked bool) json.RawMessage {
	if !marked {
		return raw
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return raw
	}
	m["ruleId"], _ = json.Marshal(r.ID)
	m["ruleName"], _ = json.Marshal(r.Name)
	m["sev"], _ = json.Marshal(strings.ToUpper(r.Severity))
	out, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return out
}
