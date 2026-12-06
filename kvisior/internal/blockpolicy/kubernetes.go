package blockpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	admission "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	typed "k8s.io/client-go/kubernetes/typed/admissionregistration/v1"
	authclient "k8s.io/client-go/kubernetes/typed/authorization/v1"
	"k8s.io/client-go/rest"
)

type Client struct {
	alertNames    map[string]bool
	admissions    typed.AdmissionregistrationV1Interface
	extensions    dynamic.Interface
	authorization authclient.AuthorizationV1Interface
}

func NewClient(cfg *rest.Config) (*Client, error) {
	cfg = rest.CopyConfig(cfg)
	cfg.Timeout = 15 * time.Second
	a, err := typed.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	d, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	auth, err := authclient.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	names, err := alertNames(os.Getenv("BLOCK_POLICY_ALERT_NAMES"))
	if err != nil {
		return nil, err
	}
	return &Client{admissions: a, extensions: d, authorization: auth, alertNames: names}, nil
}

type Registry struct {
	Policies       []admission.ValidatingAdmissionPolicy        `json:"policies"`
	Bindings       []admission.ValidatingAdmissionPolicyBinding `json:"bindings"`
	Kyverno        []unstructured.Unstructured                  `json:"kyverno"`
	Warnings       []string                                     `json:"warnings,omitempty"`
	Managed        map[string]Selection                         `json:"managed"`
	KyvernoSummary bool                                         `json:"kyvernoSummary,omitempty"`
}

func (c *Client) List(ctx context.Context, fullKyverno bool) (Registry, error) {
	var out Registry
	policies, err := c.admissions.ValidatingAdmissionPolicies().List(ctx, meta.ListOptions{})
	if err != nil {
		return out, err
	}
	bindings, err := c.admissions.ValidatingAdmissionPolicyBindings().List(ctx, meta.ListOptions{})
	if err != nil {
		return out, err
	}
	out.Managed = make(map[string]Selection)
	for i := range policies.Items {
		p := &policies.Items[i]
		if s, ok := managedSelection(p); ok {
			out.Managed[p.Name] = s
		}
	}
	out.KyvernoSummary = !fullKyverno
	out.Policies = policies.Items
	out.Bindings = bindings.Items
	for _, res := range []string{"clusterpolicies", "policies"} {
		items, err := c.extensions.Resource(schema.GroupVersionResource{Group: "kyverno.io", Version: "v1", Resource: res}).List(ctx, meta.ListOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			out.Warnings = append(out.Warnings, "Kyverno "+res+": "+err.Error())
			continue
		}
		for _, item := range items.Items {
			if !fullKyverno {
				item = kyvernoSummary(item)
			}
			out.Kyverno = append(out.Kyverno, item)
		}
	}
	return out, nil
}
func conflict(name, reason string) error {
	return apierrors.NewConflict(schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "validatingadmissionpolicies"}, name, fmt.Errorf("%s", reason))
}
func (c *Client) Create(ctx context.Context, p Pair) (Pair, error) {
	ps, bs := c.admissions.ValidatingAdmissionPolicies(), c.admissions.ValidatingAdmissionPolicyBindings()
	name := p.Policy.Name
	current, err := ps.Get(ctx, name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		existing, listErr := bs.List(ctx, meta.ListOptions{})
		if listErr != nil {
			return Pair{}, listErr
		}
		for _, b := range existing.Items {
			if b.Name == name || b.Spec.PolicyName == name {
				current, err = ps.Get(ctx, name, meta.GetOptions{})
				if apierrors.IsNotFound(err) {
					return Pair{}, conflict(name, "a binding already exists for this name")
				}
				break
			}
		}
		if apierrors.IsNotFound(err) {
			current, err = ps.Create(ctx, p.Policy, meta.CreateOptions{FieldManager: manager})
		}
		if apierrors.IsAlreadyExists(err) {
			current, err = ps.Get(ctx, name, meta.GetOptions{})
		}
		if err != nil {
			return Pair{}, err
		}
	} else if err != nil {
		return Pair{}, err
	}
	if current.DeletionTimestamp != nil {
		return Pair{}, conflict(name, "policy is being deleted")
	}
	if len(current.OwnerReferences) != 0 || current.Labels[managedKey] != manager || current.Annotations[intentKey] != p.Policy.Annotations[intentKey] {
		return Pair{}, conflict(name, "another policy uses this name")
	}
	var bound *admission.ValidatingAdmissionPolicyBinding
	if !sameManagedSpec(current, p.Policy) {
		// A legacy policy scoped only by its binding can be returned on an
		// idempotent retry, but creating a binding for it would be unsafe.
		bound, err = c.managedBinding(ctx, current)
		if err == nil && bound == nil {
			return Pair{}, conflict(name, "legacy policy needs a namespace selector before binding creation")
		}
	} else {
		p.Binding.OwnerReferences = []meta.OwnerReference{{APIVersion: apiVersion, Kind: "ValidatingAdmissionPolicy", Name: name, UID: current.UID}}
		bound, err = bs.Create(ctx, p.Binding, meta.CreateOptions{FieldManager: manager})
		if apierrors.IsAlreadyExists(err) {
			bound, err = bs.Get(ctx, name, meta.GetOptions{})
		}
		if err == nil && (bound.DeletionTimestamp != nil || len(bound.OwnerReferences) != 1 || !ownedBy(bound, current) || !sameBinding(bound, p.Binding)) {
			return Pair{}, conflict(name, "the existing binding has a different configuration")
		}
	}
	if err != nil {
		return Pair{}, fmt.Errorf("policy saved but binding not confirmed. Retry creation: %w", err)
	}
	latest, err := ps.Get(ctx, name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		return Pair{}, conflict(name, "policy changed during creation. Refresh and retry")
	}
	if err != nil {
		return Pair{}, err
	}
	if latest.UID != current.UID || latest.DeletionTimestamp != nil || len(latest.OwnerReferences) != 0 || latest.Labels[managedKey] != manager || latest.Annotations[intentKey] != current.Annotations[intentKey] || !equality.Semantic.DeepEqual(policySpec(latest), policySpec(current)) {
		return Pair{}, conflict(name, "policy changed during creation. Refresh and retry")
	}
	return Pair{latest, bound}, nil
}
func ownedBy(b *admission.ValidatingAdmissionPolicyBinding, p *admission.ValidatingAdmissionPolicy) bool {
	for _, ref := range b.OwnerReferences {
		if ref.UID == p.UID && ref.Name == p.Name && ref.Kind == "ValidatingAdmissionPolicy" && ref.APIVersion == apiVersion {
			return true
		}
	}
	return false
}

// Compare the effective match including API-server defaults.
func normalizeMatch(m *admission.MatchResources) *admission.MatchResources {
	if m == nil {
		return nil
	}
	for _, list := range [][]admission.NamedRuleWithOperations{m.ResourceRules, m.ExcludeResourceRules} {
		for i := range list {
			if scope := list[i].Scope; scope != nil && *scope == admission.AllScopes {
				list[i].Scope = nil
			}
		}
	}
	if m.MatchPolicy != nil && *m.MatchPolicy == admission.Equivalent {
		m.MatchPolicy = nil
	}
	if m.NamespaceSelector != nil && len(m.NamespaceSelector.MatchLabels)+len(m.NamespaceSelector.MatchExpressions) == 0 {
		m.NamespaceSelector = nil
	}
	if m.ObjectSelector != nil && len(m.ObjectSelector.MatchLabels)+len(m.ObjectSelector.MatchExpressions) == 0 {
		m.ObjectSelector = nil
	}
	if equality.Semantic.DeepEqual(*m, admission.MatchResources{}) {
		return nil
	}
	return m
}

func policySpec(p *admission.ValidatingAdmissionPolicy) admission.ValidatingAdmissionPolicySpec {
	s := p.DeepCopy().Spec
	s.MatchConstraints = normalizeMatch(s.MatchConstraints)
	return s
}

func sameManagedSpec(current, wanted *admission.ValidatingAdmissionPolicy) bool {
	existing := policySpec(current)
	if equality.Semantic.DeepEqual(existing, policySpec(wanted)) {
		return true
	}
	var selection Selection
	if json.Unmarshal([]byte(wanted.Annotations[intentKey]), &selection) != nil {
		return false
	}
	previous, err := build(selection, legacyMessages)
	if err != nil {
		return false
	}
	previous.Policy.Spec.MatchConstraints.NamespaceSelector = wanted.Spec.MatchConstraints.NamespaceSelector
	return equality.Semantic.DeepEqual(existing, policySpec(previous.Policy))
}

func sameBinding(a, b *admission.ValidatingAdmissionPolicyBinding) bool {
	if a.Labels[managedKey] != manager {
		return false
	}
	first, second := a.DeepCopy().Spec, b.DeepCopy().Spec
	first.MatchResources = normalizeMatch(first.MatchResources)
	second.MatchResources = normalizeMatch(second.MatchResources)
	return equality.Semantic.DeepEqual(first, second)
}
func managedSelection(p *admission.ValidatingAdmissionPolicy) (Selection, bool) {
	var s Selection
	if p.DeletionTimestamp != nil || len(p.OwnerReferences) != 0 || p.Labels[managedKey] != manager || json.Unmarshal([]byte(p.Annotations[intentKey]), &s) != nil || s.Name != p.Name {
		return Selection{}, false
	}
	pair, err := Build(s)
	if err != nil {
		return Selection{}, false
	}
	// Older policies applied the namespace selector on the binding only.
	// Keep them manageable, but never create a new binding for their broader spec.
	if current := policySpec(p).MatchConstraints; s.Namespace != "*" && p.Annotations[scopeKey] == "" && current != nil && current.NamespaceSelector == nil {
		pair.Policy.Spec.MatchConstraints.NamespaceSelector = nil
	}
	return s, sameManagedSpec(p, pair.Policy)
}

func (c *Client) Alerts(ctx context.Context, name string, seen policyVersion, enabled bool) (*admission.ValidatingAdmissionPolicy, error) {
	if !c.alertNames[name] {
		return nil, apierrors.NewForbidden(schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "validatingadmissionpolicies"}, name, fmt.Errorf("alert changes are not enabled for this policy"))
	}
	ps := c.admissions.ValidatingAdmissionPolicies()
	p, err := ps.Get(ctx, name, meta.GetOptions{})
	if err != nil {
		return nil, err
	}
	if p.UID != seen.UID || p.ResourceVersion != seen.ResourceVersion {
		return nil, conflict(name, "Policy changed. Refresh and review it before changing alerts.")
	}
	s, ok := managedSelection(p)
	if !ok {
		return nil, conflict(name, "this policy is read-only")
	}
	s.Alerts = enabled
	desired, err := Build(s)
	if err != nil {
		return nil, err
	}
	annotations := append([]admission.AuditAnnotation(nil), p.Spec.AuditAnnotations...)
	found := false
	for i := range annotations {
		if annotations[i].Key == alertKey {
			annotations[i] = desired.Policy.Spec.AuditAnnotations[0]
			found = true
		}
	}
	if !found {
		annotations = append(annotations, desired.Policy.Spec.AuditAnnotations[0])
	}
	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"resourceVersion": p.ResourceVersion, "annotations": map[string]string{intentKey: desired.Policy.Annotations[intentKey]}}, "spec": map[string]any{"auditAnnotations": annotations}})
	if err != nil {
		return nil, err
	}
	return ps.Patch(ctx, name, types.MergePatchType, patch, meta.PatchOptions{FieldManager: manager})
}
