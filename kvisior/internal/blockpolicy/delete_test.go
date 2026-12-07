package blockpolicy

import (
	"context"
	"errors"
	"k8s.io/apimachinery/pkg/runtime"
	"testing"

	admission "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestDeleteManaged(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Pair, *policyVersion)
		allow  bool
	}{
		{"managed", nil, true},
		{"recreated", func(_ *Pair, d *policyVersion) { d.UID = "old" }, false},
		{"stale version", func(_ *Pair, d *policyVersion) { d.ResourceVersion = "1" }, false},
		{"externally owned policy", func(p *Pair, _ *policyVersion) {
			p.Policy.OwnerReferences = []meta.OwnerReference{{Name: "external", UID: "controller"}}
		}, false},
		{"external policy", func(p *Pair, _ *policyVersion) { delete(p.Policy.Labels, managedKey) }, false},
		{"changed checks", func(p *Pair, _ *policyVersion) { p.Policy.Spec.Validations[0].Expression = "true" }, false},
		{"external binding", func(p *Pair, _ *policyVersion) { p.Binding.OwnerReferences = nil }, false},
		{"additional owner", func(p *Pair, _ *policyVersion) {
			p.Binding.OwnerReferences = append(p.Binding.OwnerReferences, meta.OwnerReference{Name: "other", UID: "other"})
		}, false},
		{"additional binding", func(p *Pair, _ *policyVersion) { p.Binding.Name = "external" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair, err := Build(Selection{Name: "managed", Namespace: "default", Mode: "Deny", Rules: []string{"privileged"}})
			if err != nil {
				t.Fatal(err)
			}
			pair.Policy.UID = "current"
			pair.Policy.ResourceVersion = "10"
			pair.Binding.UID = "binding"
			pair.Binding.ResourceVersion = "7"
			pair.Binding.OwnerReferences = []meta.OwnerReference{{APIVersion: apiVersion, Kind: "ValidatingAdmissionPolicy", Name: "managed", UID: "current"}}
			seen := policyVersion{UID: "current", ResourceVersion: "10"}
			if tc.change != nil {
				tc.change(&pair, &seen)
			}
			f := fake.NewSimpleClientset(pair.Policy, pair.Binding)
			f.PrependReactor("delete", "validatingadmissionpolicybindings", func(action ktesting.Action) (bool, runtime.Object, error) {
				opts := action.(ktesting.DeleteAction).GetDeleteOptions()
				return len(opts.DryRun) > 0, nil, nil
			})
			c := Client{admissions: f.AdmissionregistrationV1()}
			err = c.deleteManaged(context.Background(), "managed", seen)
			if !tc.allow && !apierrors.IsConflict(err) {
				t.Fatalf("expected conflict, got %v", err)
			}
			if tc.allow && err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, a := range f.Actions() {
				if a.GetVerb() != "delete" {
					continue
				}
				o := a.(ktesting.DeleteAction).GetDeleteOptions()
				if o.Preconditions == nil || o.Preconditions.UID == nil || o.Preconditions.ResourceVersion == nil {
					t.Fatal("missing preconditions")
				}
				if a.Matches("delete", "validatingadmissionpolicybindings") {
					if *o.Preconditions.UID != "binding" || *o.Preconditions.ResourceVersion != "7" {
						t.Fatal("wrong binding preconditions")
					}
				} else if !a.Matches("delete", "validatingadmissionpolicies") || *o.Preconditions.UID != "current" || *o.Preconditions.ResourceVersion != "10" || o.PropagationPolicy == nil || *o.PropagationPolicy != meta.DeletePropagationOrphan {
					t.Fatalf("unexpected policy delete: %v", a)
				}
				count++
			}
			if (tc.allow && count != 3) || (!tc.allow && count != 0) {
				t.Fatalf("delete requests: %d", count)
			}
		})
	}
}

func TestWebhookInventoryExposesOnlyMatchingRulesAndHandler(t *testing.T) {
	endpoint := "https://user:password@example.org/private?token=secret"
	f := fake.NewSimpleClientset(&admission.ValidatingWebhookConfiguration{
		ObjectMeta: meta.ObjectMeta{Name: "outside"},
		Webhooks:   []admission.ValidatingWebhook{{Name: "a.example.org", ClientConfig: admission.WebhookClientConfig{URL: &endpoint, CABundle: []byte("pem")}}},
	})
	c := Client{admissions: f.AdmissionregistrationV1()}
	cfg, err := c.webhooks(context.Background())
	if err != nil || len(cfg) != 1 || len(cfg[0].Webhooks) != 1 || cfg[0].Webhooks[0].Handler != "example.org" {
		t.Fatalf("%v %v", cfg, err)
	}
	if len(f.Actions()) != 1 || !f.Actions()[0].Matches("list", "validatingwebhookconfigurations") {
		t.Fatal(f.Actions())
	}
}

func TestBindingDeleteFailurePreservesPolicy(t *testing.T) {
	pair, err := Build(Selection{Name: "managed", Namespace: "blue", Mode: "Deny", Rules: []string{"privileged"}})
	if err != nil {
		t.Fatal(err)
	}
	pair.Policy.UID = "current"
	pair.Policy.ResourceVersion = "10"
	pair.Binding.OwnerReferences = []meta.OwnerReference{{APIVersion: apiVersion, Kind: "ValidatingAdmissionPolicy", Name: pair.Policy.Name, UID: pair.Policy.UID}}
	f := fake.NewSimpleClientset(pair.Policy, pair.Binding)
	f.PrependReactor("delete", "validatingadmissionpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		if len(action.(ktesting.DeleteAction).GetDeleteOptions().DryRun) == 0 {
			t.Fatal("deleted policy after binding conflict")
		}
		return true, nil, nil
	})
	changed := conflict("managed", "binding changed")
	f.PrependReactor("delete", "validatingadmissionpolicybindings", func(ktesting.Action) (bool, runtime.Object, error) { return true, nil, changed })
	c := Client{admissions: f.AdmissionregistrationV1()}
	if err := c.deleteManaged(context.Background(), "managed", policyVersion{"current", "10"}); !errors.Is(err, changed) {
		t.Fatal(err)
	}
}

func TestRejectedPolicyDeleteKeepsEnforcement(t *testing.T) {
	pair, err := Build(Selection{Name: "managed", Namespace: "blue", Mode: "Deny", Rules: []string{"privileged"}})
	if err != nil {
		t.Fatal(err)
	}
	pair.Policy.UID, pair.Policy.ResourceVersion = "current", "10"
	pair.Binding.OwnerReferences = []meta.OwnerReference{{APIVersion: apiVersion, Kind: "ValidatingAdmissionPolicy", Name: pair.Policy.Name, UID: pair.Policy.UID}}
	f := fake.NewSimpleClientset(pair.Policy, pair.Binding)
	f.PrependReactor("delete", "validatingadmissionpolicybindings", func(a ktesting.Action) (bool, runtime.Object, error) {
		if len(a.(ktesting.DeleteAction).GetDeleteOptions().DryRun) == 0 {
			t.Fatal("removed enforcement before policy deletion")
		}
		return true, nil, nil
	})
	f.PrependReactor("delete", "validatingadmissionpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, conflict("managed", "policy changed")
	})
	c := Client{admissions: f.AdmissionregistrationV1()}
	if err := c.deleteManaged(context.Background(), "managed", policyVersion{"current", "10"}); !apierrors.IsConflict(err) {
		t.Fatal(err)
	}
	if _, err := f.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(context.Background(), "managed", meta.GetOptions{}); err != nil {
		t.Fatal(err)
	}
}
