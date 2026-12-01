package k8s

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestManagerRejectsDisallowedNamespacesBeforeKubernetesCalls(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "allowed")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "")
	tests := []struct {
		name    string
		objects []runtime.Object
		call    func(*Manager) error
	}{
		{
			name: "create",
			call: func(m *Manager) error {
				return m.Create(context.Background(), "demo", "denied", []string{"ssh"})
			},
		},
		{
			name: "delete",
			call: func(m *Manager) error {
				return m.Delete(context.Background(), "demo", "denied")
			},
		},
		{
			name: "list",
			call: func(m *Manager) error {
				_, err := m.List(context.Background(), "denied")
				return err
			},
		},
		{
			name: "service",
			objects: []runtime.Object{&corev1.Service{ObjectMeta: metav1.ObjectMeta{
				Name: "h-demo", Namespace: "denied",
			}}},
			call: func(m *Manager) error {
				_, err := m.GetService(context.Background(), "demo", "denied")
				return err
			},
		},
		{
			name:    "namespace check",
			objects: []runtime.Object{&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "denied"}}},
			call: func(m *Manager) error {
				return m.CheckNamespace(context.Background(), "denied")
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := fake.NewSimpleClientset(test.objects...)
			manager := New(client)
			if err := test.call(manager); err == nil {
				t.Fatal("operation outside the namespace allowlist returned nil error")
			}
			if len(client.Actions()) != 0 {
				t.Fatalf("operation made Kubernetes calls before rejection: %v", client.Actions())
			}
		})
	}
}

func TestManagerLogsRejectDisallowedNamespaceBeforeReading(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "allowed")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "")
	requests := 0
	manager := newLogsTestManager(t, regressionRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		return regressionLogsResponse(req, strings.NewReader("log line\n")), nil
	}))

	if _, err := manager.Logs(context.Background(), "demo", "denied", 10); err == nil {
		t.Fatal("Logs outside the allowlist returned nil error")
	}
	if err := manager.StreamLogs(context.Background(), "demo", "denied", func([]byte) error { return nil }); err == nil {
		t.Fatal("StreamLogs outside the allowlist returned nil error")
	}
	if requests != 0 {
		t.Fatalf("log operations made %d requests before namespace rejection", requests)
	}
}

func TestManagerListUsesOnlyAllowedNamespaces(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "release-ns")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "team-a,team-b")
	client := fake.NewSimpleClientset(
		managedTestPod("h-a", "team-a", "a"),
		managedTestPod("h-b", "team-b", "b"),
		managedTestPod("h-c", "team-c", "c"),
	)
	manager := New(client)

	pods, err := manager.List(context.Background(), "")
	if err != nil {
		t.Fatalf("List returned an error: %v", err)
	}
	if len(pods) != 2 {
		t.Fatalf("List returned %d pods, want only the 2 allowed namespaces", len(pods))
	}
	for _, action := range client.Actions() {
		if action.GetResource().Resource == "namespaces" {
			t.Fatalf("List used cluster-wide Namespace RBAC: %v", action)
		}
		if list, ok := action.(k8stesting.ListAction); ok && list.GetNamespace() == "" {
			t.Fatalf("List used an all-namespace pod request: %v", action)
		}
	}
}

func TestReconcileLeavesNetworkPoliciesToAdministrator(t *testing.T) {
	client := fake.NewSimpleClientset()
	manager := New(client, "test")
	if err := manager.Create(context.Background(), "demo", "test", []string{"ssh"}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, action := range client.Actions() {
		if action.GetResource().Resource == "networkpolicies" {
			t.Fatalf("unexpected NetworkPolicy request: %v", action)
		}
	}
}

func managedTestPod(name, namespace, userName string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: namespace, Labels: labels(name, userName),
	}}
}
