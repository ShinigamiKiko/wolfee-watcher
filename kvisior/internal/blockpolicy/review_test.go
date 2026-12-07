package blockpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	if _, err := api.Alerts(context.Background(), "managed", policyVersion{}, true); err == nil {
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
	if err := json.Unmarshal([]byte(`{"apiVersion":"kyverno.io/v1","kind":"ClusterPolicy","metadata":{"name":"example","annotations":{"note":"private-marker"}},"spec":{"rules":[{"name":"generated","generate":{"kind":"Secret","data":{"stringData":{"key":"private-marker"}}}},{"name":"validate","validate":{"failureAction":"Enforce","failureActionOverrides":[{"action":"Audit","namespaces":["private-marker"]}],"message":"private-marker"}},{"name":"verify","verifyImages":[{"failureAction":"Audit","attestors":["private-marker"]},{"failureAction":"Enforce"}]}]}}`), &src); err != nil {
		t.Fatal(err)
	}
	out := kyvernoSummary(src)
	raw, err := json.Marshal(out)
	if !strings.Contains(string(raw), `"verifyImages":[{"failureAction":"Audit"},{"failureAction":"Enforce"}]`) {
		t.Fatalf("missing image verification actions: %s", raw)
	}
	if !strings.Contains(string(raw), `"failureActionOverrides":[{"action":"Audit"}]`) || err != nil || strings.Contains(string(raw), "private-marker") || !strings.Contains(string(raw), "Enforce") || out.GetName() != "example" {
		t.Fatalf("projection %s %v", raw, err)
	}
}
func TestNoAlertChangesOutsideOperatorList(t *testing.T) {
	names, err := alertNames(`["listed"]`)
	if err != nil {
		t.Fatal(err)
	}
	c := Client{alertNames: names}
	if _, err := c.Alerts(context.Background(), "other", policyVersion{}, true); err == nil {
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

func TestScopedPolicyCompatibility(t *testing.T) {
	s := Selection{Name: "managed", Namespace: "blue", Mode: "Deny", Rules: []string{"hostpid"}}
	want, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	if want.Policy.Spec.MatchConstraints.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != s.Namespace {
		t.Fatal("missing policy scope")
	}
	for _, messages := range []map[string]string{nil, legacyMessages} {
		old, err := build(s, messages)
		if err != nil {
			t.Fatal(err)
		}
		old.Policy.Spec.MatchConstraints.NamespaceSelector = nil
		if _, ok := managedSelection(old.Policy); ok {
			t.Fatal("broadened new policy accepted")
		}
		delete(old.Policy.Annotations, scopeKey)
		if _, ok := managedSelection(old.Policy); !ok {
			t.Fatal("legacy policy not recognized")
		}
		if sameManagedSpec(old.Policy, want.Policy) {
			t.Fatal("unsafe legacy scope accepted for creation")
		}
		old.Policy.UID = "legacy"
		old.Binding.OwnerReferences = []meta.OwnerReference{{APIVersion: apiVersion, Kind: "ValidatingAdmissionPolicy", Name: s.Name, UID: old.Policy.UID}}
		f := fake.NewSimpleClientset(old.Policy, old.Binding)
		c := Client{admissions: f.AdmissionregistrationV1()}
		if _, err := c.Create(context.Background(), want); err != nil {
			t.Fatalf("legacy retry: %v", err)
		}
		for _, action := range f.Actions() {
			if action.GetVerb() == "create" {
				t.Fatal("legacy retry attempted a write")
			}
		}
		now := meta.Now()
		old.Binding.DeletionTimestamp = &now
		f = fake.NewSimpleClientset(old.Policy, old.Binding)
		c = Client{admissions: f.AdmissionregistrationV1()}
		if _, err := c.Create(context.Background(), want); !apierrors.IsConflict(err) {
			t.Fatalf("terminating legacy binding: %v", err)
		}
		for _, action := range f.Actions() {
			if action.GetVerb() != "get" && action.GetVerb() != "list" {
				t.Fatalf("unexpected action: %s", action.GetVerb())
			}
		}
	}
}

func TestCreateRechecksPolicyAfterBinding(t *testing.T) {
	pair, err := Build(Selection{Name: "managed", Namespace: "blue", Mode: "Warn", Rules: []string{"hostpid"}})
	if err != nil {
		t.Fatal(err)
	}
	pair.Policy.UID = "expected"
	f := fake.NewSimpleClientset(pair.Policy)
	reads := 0
	f.PrependReactor("get", "validatingadmissionpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
		reads++
		p := pair.Policy.DeepCopy()
		if reads > 1 {
			p.UID = "replacement"
		}
		return true, p, nil
	})
	c := Client{admissions: f.AdmissionregistrationV1()}
	if _, err := c.Create(context.Background(), pair); !apierrors.IsConflict(err) {
		t.Fatal(err)
	}
}

func TestStaleAlertVersion(t *testing.T) {
	pair, err := Build(Selection{Name: "managed", Namespace: "blue", Mode: "Warn", Rules: []string{"hostpid"}})
	if err != nil {
		t.Fatal(err)
	}
	pair.Policy.UID = "current"
	pair.Policy.ResourceVersion = "3"
	f := fake.NewSimpleClientset(pair.Policy)
	h := Handler{Client: &Client{admissions: f.AdmissionregistrationV1(), alertNames: map[string]bool{"managed": true}}}
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"alerts":true}`, 400},
		{`{"alerts":true,"uid":"previous","resourceVersion":"3"}`, 409},
		{`{"alerts":true,"uid":"current","resourceVersion":"2"}`, 409},
		{`{"alerts":true,"uid":"current","resourceVersion":"3"}`, 200},
	} {
		r := httptest.NewRequest(http.MethodPatch, Path+"/managed", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("got %d for %s: %s", w.Code, tc.body, w.Body.String())
		}
	}
}

func TestLoadExplicitKubeconfigs(t *testing.T) {
	dir := t.TempDir()
	clusters := filepath.Join(dir, "clusters")
	contexts := filepath.Join(dir, "contexts")
	if err := os.WriteFile(clusters, []byte("apiVersion: v1\nkind: Config\nclusters:\n- name: local\n  cluster:\n    server: https://example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(contexts, []byte("apiVersion: v1\nkind: Config\ncurrent-context: ctx\ncontexts:\n- name: ctx\n  context:\n    cluster: local\n"), 0600); err != nil {
		t.Fatal(err)
	}
	paths := strings.Join([]string{contexts, clusters}, string(os.PathListSeparator))
	cfg, err := loadKubeconfig(paths)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "https://example.test" {
		t.Fatal(cfg.Host)
	}
	missing := filepath.Join(dir, "missing")
	bad := filepath.Join(dir, "malformed")
	if err := os.WriteFile(bad, []byte("clusters: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadKubeconfig(missing + string(os.PathListSeparator) + paths); err != nil || cfg.Host != "https://example.test" {
		t.Fatalf("valid list with missing entry: %v", err)
	}
	for _, unusable := range []string{missing, contexts, paths + string(os.PathListSeparator) + bad} {
		if _, err := loadKubeconfig(unusable); err == nil {
			t.Fatal("accepted unusable configuration:", unusable)
		}
	}
}
