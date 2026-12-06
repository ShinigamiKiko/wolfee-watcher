package blockpolicy

import (
	"context"
	"encoding/json"

	authz "k8s.io/api/authorization/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

type deletion struct {
	UID             types.UID `json:"uid"`
	ResourceVersion string    `json:"resourceVersion"`
}

// RBAC grants delete by exact resource name. Kubernetes independently enforces it on Delete.
func (c *Client) canDelete(ctx context.Context, name string) (bool, error) {
	return c.canChange(ctx, name, "delete")
}

func (c *Client) canChange(ctx context.Context, name, verb string) (bool, error) {
	if verb == "patch" && !c.alertNames[name] {
		return false, nil
	}
	review, err := c.authorization.SelfSubjectAccessReviews().Create(ctx, &authz.SelfSubjectAccessReview{
		Spec: authz.SelfSubjectAccessReviewSpec{ResourceAttributes: &authz.ResourceAttributes{
			Group: "admissionregistration.k8s.io", Resource: "validatingadmissionpolicies", Verb: verb, Name: name,
		}},
	}, meta.CreateOptions{})
	if err != nil {
		return false, err
	}
	return review.Status.Allowed, nil
}

func (c *Client) deleteManaged(ctx context.Context, name string, seen deletion) error {
	ps := c.admissions.ValidatingAdmissionPolicies()
	p, err := ps.Get(ctx, name, meta.GetOptions{})
	if err != nil {
		return err
	}
	if p.UID != seen.UID || p.ResourceVersion != seen.ResourceVersion {
		return conflict(name, "Policy changed. Refresh and review it before deleting.")
	}
	var s Selection
	if len(p.OwnerReferences) != 0 || p.Labels[managedKey] != manager || json.Unmarshal([]byte(p.Annotations[intentKey]), &s) != nil || s.Name != name {
		return conflict(name, "This policy is read-only.")
	}
	pair, err := Build(s)
	if err != nil || !sameManagedSpec(p, pair.Policy) {
		return conflict(name, "The policy differs from its managed configuration.")
	}
	bindings, err := c.admissions.ValidatingAdmissionPolicyBindings().List(ctx, meta.ListOptions{})
	if err != nil {
		return err
	}
	for _, b := range bindings.Items {
		if (b.Spec.PolicyName == name || ownedBy(&b, p)) && (b.Name != name || len(b.OwnerReferences) != 1 || !ownedBy(&b, p) || !sameBinding(&b, pair.Binding)) {
			return conflict(name, "This policy has an external or modified binding.")
		}
	}
	// The binding already has an ownerReference to the policy UID. Kubernetes removes it.
	background := meta.DeletePropagationBackground
	return ps.Delete(ctx, name, meta.DeleteOptions{PropagationPolicy: &background, Preconditions: &meta.Preconditions{UID: &seen.UID, ResourceVersion: &seen.ResourceVersion}})
}
