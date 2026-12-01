package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wolfee-watcher/honey-operator/internal/k8s"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestCreateCreatesNetworkPolicyAndReportsStatus(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "test")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "")
	client := fake.NewSimpleClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "test"}})
	s := &Server{manager: k8s.New(client)}
	req := httptest.NewRequest(http.MethodPost, "/api/honeypots", bytes.NewBufferString(`{"name":"demo","namespace":"test","services":["ssh"]}`))
	w := httptest.NewRecorder()
	s.handleCreate(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["networkPolicy"] != "h-demo-isolation" {
		t.Errorf("networkPolicy = %q, want h-demo-isolation", body["networkPolicy"])
	}
	if !strings.Contains(body["warning"], "Other matching NetworkPolicies") {
		t.Errorf("warning does not explain additive policies: %q", body["warning"])
	}
	policyCreated := false
	for _, action := range client.Actions() {
		if action.GetVerb() == "create" && action.GetResource().Resource == "networkpolicies" {
			policyCreated = true
		}
	}
	if !policyCreated {
		t.Fatal("Create did not create a NetworkPolicy")
	}
}

func TestAPIRejectsDisallowedNamespaces(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "allowed")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "")
	tests := []struct {
		name   string
		method string
		target string
		body   string
		call   func(*Server, http.ResponseWriter, *http.Request)
	}{
		{
			name: "create", method: http.MethodPost, target: "/api/honeypots",
			body: `{"name":"demo","namespace":"denied","services":["ssh"]}`,
			call: func(s *Server, w http.ResponseWriter, r *http.Request) { s.handleCreate(w, r) },
		},
		{
			name: "delete", method: http.MethodDelete, target: "/api/honeypots/demo?namespace=denied",
			call: func(s *Server, w http.ResponseWriter, r *http.Request) { s.handleDelete(w, r, "demo") },
		},
		{
			name: "list", method: http.MethodGet, target: "/api/honeypots?namespace=denied",
			call: func(s *Server, w http.ResponseWriter, r *http.Request) { s.handleList(w, r) },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := fake.NewSimpleClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "denied"}})
			s := &Server{manager: k8s.New(client)}
			r := httptest.NewRequest(test.method, test.target, strings.NewReader(test.body))
			w := httptest.NewRecorder()
			test.call(s, w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403; body: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestListReturnsConfiguredNamespaceAllowlist(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "release-ns")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "team-a,team-b")
	s := &Server{manager: k8s.New(fake.NewSimpleClientset())}
	r := httptest.NewRequest(http.MethodGet, "/api/honeypots", nil)
	w := httptest.NewRecorder()
	s.handleList(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var body struct {
		Namespaces       []string `json:"namespaces"`
		DefaultNamespace string   `json:"defaultNamespace"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Namespaces) != 2 || body.Namespaces[0] != "team-a" || body.Namespaces[1] != "team-b" {
		t.Fatalf("namespaces = %v, want [team-a team-b]", body.Namespaces)
	}
	if body.DefaultNamespace != "team-a" {
		t.Fatalf("defaultNamespace = %q, want team-a", body.DefaultNamespace)
	}
}
