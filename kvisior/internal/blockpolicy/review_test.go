package blockpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExplicitCreateScope(t *testing.T) {
	for _, tc := range []struct {
		scope, ns string
		code      int
	}{
		{"namespace", "*", 400}, {"namespace", "", 400}, {"cluster", "blue", 400}, {"", "*", 400},
		{"namespace", "future-ns", 201}, {"cluster", "", 201}, {"", "legacy-ns", 201},
	} {
		client := fake.NewSimpleClientset()
		h := Handler{Client: &Client{admissions: client.AdmissionregistrationV1()}}
		body, _ := json.Marshal(map[string]any{"name": "scope-test", "scope": tc.scope, "namespace": tc.ns, "mode": "Deny", "rules": []string{"hostpid"}})
		req := httptest.NewRequest(http.MethodPost, Path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.code {
			t.Fatalf("scope %q ns %q: %d %s", tc.scope, tc.ns, w.Code, w.Body.String())
		}
		if w.Code == 201 {
			b, err := client.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(context.Background(), "scope-test", meta.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if tc.ns == "" && b.Spec.MatchResources != nil || tc.ns != "" && (b.Spec.MatchResources == nil || b.Spec.MatchResources.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != tc.ns) {
				t.Fatalf("incorrect scope for %s", tc.ns)
			}
		}
	}
}
func TestManagedSelectionChecksActualPolicy(t *testing.T) {
	p, err := Build(Selection{Name: "managed", Namespace: "*", Mode: "Warn", Rules: []string{"hostpid"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := managedSelection(p.Policy); !ok {
		t.Fatal("valid policy not recognized")
	}
	copy := p.Policy.DeepCopy()
	copy.Name = "copy"
	if _, ok := managedSelection(copy); ok {
		t.Fatal("external copy recognized")
	}
	copy = p.Policy.DeepCopy()
	copy.Spec.Validations[0].Expression = "true"
	c := fake.NewSimpleClientset(copy)
	api := Client{admissions: c.AdmissionregistrationV1(), alertNames: map[string]bool{"managed": true}}
	if err := api.Alerts(context.Background(), "managed", true); err == nil {
		t.Fatal("changed policy accepted")
	}
	for _, act := range c.Actions() {
		if act.GetVerb() == "patch" {
			t.Fatal("unexpected mutation")
		}
	}
}
func TestRetryTerminatingPair(t *testing.T) {
	for _, kind := range []string{"policy", "binding"} {
		t.Run(kind, func(t *testing.T) {
			want, err := Build(Selection{Name: "managed", Namespace: "*", Mode: "Warn", Rules: []string{"hostpid"}})
			if err != nil {
				t.Fatal(err)
			}
			p, b := want.Policy.DeepCopy(), want.Binding.DeepCopy()
			p.UID = "current"
			b.OwnerReferences = []meta.OwnerReference{{APIVersion: apiVersion, Kind: "ValidatingAdmissionPolicy", Name: p.Name, UID: p.UID}}
			now := meta.Now()
			if kind == "policy" {
				p.DeletionTimestamp = &now
			} else {
				b.DeletionTimestamp = &now
			}
			client := fake.NewSimpleClientset(p, b)
			c := Client{admissions: client.AdmissionregistrationV1()}
			if _, err = c.Create(context.Background(), want); !apierrors.IsConflict(err) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestKyvernoViewerProjection(t *testing.T) {
	var src unstructured.Unstructured
	if err := json.Unmarshal([]byte(`{"apiVersion":"kyverno.io/v1","kind":"ClusterPolicy","metadata":{"name":"example","annotations":{"note":"private-marker"}},"spec":{"rules":[{"name":"generated","generate":{"kind":"Secret","data":{"stringData":{"key":"private-marker"}}}},{"name":"validate","validate":{"failureAction":"Enforce","message":"private-marker"}},{"name":"verify","verifyImages":[{"failureAction":"Audit","attestors":["private-marker"]},{"failureAction":"Enforce"}]}]}}`), &src); err != nil {
		t.Fatal(err)
	}
	out := kyvernoSummary(src)
	raw, err := json.Marshal(out)
	if !strings.Contains(string(raw), `"verifyImages":[{"failureAction":"Audit"},{"failureAction":"Enforce"}]`) {
		t.Fatalf("missing image verification actions: %s", raw)
	}
	if err != nil || strings.Contains(string(raw), "private-marker") || !strings.Contains(string(raw), "Enforce") || out.GetName() != "example" {
		t.Fatalf("projection %s %v", raw, err)
	}
}
func TestNoAlertChangesOutsideOperatorList(t *testing.T) {
	names, err := alertNames(`["listed"]`)
	if err != nil {
		t.Fatal(err)
	}
	c := Client{alertNames: names}
	if err := c.Alerts(context.Background(), "other", true); err == nil {
		t.Fatal("unlisted name reached mutation")
	}
	ok, err := c.canChange(context.Background(), "other", "patch")
	if ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := alertNames(`["*"]`); err == nil {
		t.Fatal("wildcard accepted")
	}
}
