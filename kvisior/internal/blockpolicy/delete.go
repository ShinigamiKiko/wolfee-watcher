package blockpolicy

import (
	"context"
	"fmt"
	admission "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	authz "k8s.io/api/authorization/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

type policyVersion struct {
	UID             types.UID `json:"uid"`
	ResourceVersion string    `json:"resourceVersion"`
}

// RBAC grants delete by exact resource name. Kubernetes independently enforces it on Delete.
func (c *Client) canDelete(ctx context.Context, name string) (bool, error) {
	allowed, err := c.canAccess(ctx, name, "validatingadmissionpolicies", "delete")
	if err != nil || !allowed {
		return false, err
	}
	p, err := c.admissions.ValidatingAdmissionPolicies().Get(ctx, name, meta.GetOptions{})
	if err != nil {
		return false, err
	}
	binding, err := c.managedBinding(ctx, p)
	if apierrors.IsConflict(err) {
		return false, nil
	}
	if err != nil || binding == nil {
		return err == nil, err
	}
	return c.canAccess(ctx, name, "validatingadmissionpolicybindings", "delete")
}

func (c *Client) canChange(ctx context.Context, name, verb string) (bool, error) {
	if verb == "patch" && !c.alertNames[name] {
		return false, nil
	}
	return c.canAccess(ctx, name, "validatingadmissionpolicies", verb)
}

func (c *Client) canAccess(ctx context.Context, name, resource, verb string) (bool, error) {
	review, err := c.authorization.SelfSubjectAccessReviews().Create(ctx, &authz.SelfSubjectAccessReview{
		Spec: authz.SelfSubjectAccessReviewSpec{ResourceAttributes: &authz.ResourceAttributes{
			Group: "admissionregistration.k8s.io", Resource: resource, Verb: verb, Name: name,
		}},
	}, meta.CreateOptions{})
	if err != nil {
		return false, err
	}
	return review.Status.Allowed, nil
}

func (c *Client) managedBinding(ctx context.Context, p *admission.ValidatingAdmissionPolicy) (*admission.ValidatingAdmissionPolicyBinding, error) {
	s, ok := managedSelection(p)
	if !ok {
		return nil, conflict(p.Name, "This policy is read-only.")
	}
	pair, err := Build(s)
	if err != nil {
		return nil, err
	}
	bindings, err := c.admissions.ValidatingAdmissionPolicyBindings().List(ctx, meta.ListOptions{})
	if err != nil {
		return nil, err
	}
	var managed *admission.ValidatingAdmissionPolicyBinding
	for i := range bindings.Items {
		b := &bindings.Items[i]
		if b.Spec.PolicyName != p.Name && !ownedBy(b, p) {
			continue
		}
		if b.Name != p.Name || len(b.OwnerReferences) != 1 || !ownedBy(b, p) || !sameBinding(b, pair.Binding) {
			return nil, conflict(p.Name, "This policy has an external or modified binding.")
		}
		managed = b
	}
	return managed, nil
}

func (c *Client) deleteManaged(ctx context.Context, name string, seen policyVersion) error {
	ps := c.admissions.ValidatingAdmissionPolicies()
	p, err := ps.Get(ctx, name, meta.GetOptions{})
	if err != nil {
		return err
	}
	if p.UID != seen.UID || p.ResourceVersion != seen.ResourceVersion {
		return conflict(name, "Policy changed. Refresh and review it before deleting.")
	}
	binding, err := c.managedBinding(ctx, p)
	if err != nil {
		return err
	}
	orphan := meta.DeletePropagationOrphan
	opts := meta.DeleteOptions{PropagationPolicy: &orphan, Preconditions: &meta.Preconditions{UID: &seen.UID, ResourceVersion: &seen.ResourceVersion}}
	if binding != nil {
		// Check policy authorization and admission before removing its enforcement binding.
		probe := opts
		probe.DryRun = []string{meta.DryRunAll}
		if err := ps.Delete(ctx, name, probe); err != nil {
			return err
		}
		err := c.admissions.ValidatingAdmissionPolicyBindings().Delete(ctx, name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &binding.UID, ResourceVersion: &binding.ResourceVersion}})
		if err != nil {
			return err
		}
	}
	if err := ps.Delete(ctx, name, opts); err != nil {
		if binding != nil {
			return fmt.Errorf("binding deletion requested, but policy deletion failed. Refresh and retry: %w", err)
		}
		return err
	}
	return nil
}
