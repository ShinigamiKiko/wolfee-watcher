package k8s

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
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
			name: "namespace check",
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

func TestManagerCreatesHoneypotNetworkPolicy(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "test")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "")
	client := fake.NewSimpleClientset()
	if err := New(client).Create(context.Background(), "demo", "test", []string{"ssh", "dns"}); err != nil {
		t.Fatalf("Create returned an error: %v", err)
	}

	policy, err := client.NetworkingV1().NetworkPolicies("test").Get(context.Background(), "h-demo-isolation", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("managed NetworkPolicy was not created: %v", err)
	}
	wantLabels := labels("h-demo", "demo")
	for key, value := range wantLabels {
		if policy.Spec.PodSelector.MatchLabels[key] != value {
			t.Errorf("policy selector %s=%q, want %q", key, policy.Spec.PodSelector.MatchLabels[key], value)
		}
	}
	if len(policy.Spec.PodSelector.MatchLabels) != len(wantLabels) {
		t.Errorf("policy selector = %v, want full managed labels %v", policy.Spec.PodSelector.MatchLabels, wantLabels)
	}
	if len(policy.Spec.PolicyTypes) != 2 || policy.Spec.PolicyTypes[0] != networkingv1.PolicyTypeIngress || policy.Spec.PolicyTypes[1] != networkingv1.PolicyTypeEgress {
		t.Errorf("policy types = %v, want Ingress and Egress", policy.Spec.PolicyTypes)
	}
	if policy.Spec.Egress == nil || len(policy.Spec.Egress) != 0 {
		t.Errorf("policy egress = %#v, want an explicitly empty rule list", policy.Spec.Egress)
	}
	if len(policy.Spec.Ingress) != 1 || len(policy.Spec.Ingress[0].From) != 0 {
		t.Fatalf("policy ingress = %#v, want one rule without from selectors", policy.Spec.Ingress)
	}
	wantPorts := []networkingv1.NetworkPolicyPort{
		{Protocol: protocolPtr(corev1.ProtocolTCP), Port: intstrPtr(intstr.FromInt(22))},
		{Protocol: protocolPtr(corev1.ProtocolUDP), Port: intstrPtr(intstr.FromInt(5353))},
	}
	actualPorts := policy.Spec.Ingress[0].Ports
	if len(actualPorts) != len(wantPorts) {
		t.Fatalf("policy ingress ports = %#v, want %#v", actualPorts, wantPorts)
	}
	for i := range wantPorts {
		if *actualPorts[i].Protocol != *wantPorts[i].Protocol || actualPorts[i].Port.String() != wantPorts[i].Port.String() {
			t.Errorf("policy ingress port %d = %#v, want %#v", i, actualPorts[i], wantPorts[i])
		}
	}
}

func TestManagerNetworkPolicyCreateDeleteIdempotent(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "test")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "")
	client := fake.NewSimpleClientset()
	manager := New(client)
	if err := manager.Create(context.Background(), "demo", "test", []string{"ssh"}); err != nil {
		t.Fatalf("first Create returned an error: %v", err)
	}
	if err := manager.Create(context.Background(), "demo", "test", []string{"ssh"}); err != nil {
		t.Fatalf("idempotent Create returned an error: %v", err)
	}
	if _, err := client.NetworkingV1().NetworkPolicies("test").Get(context.Background(), "h-demo-isolation", metav1.GetOptions{}); err != nil {
		t.Fatalf("managed NetworkPolicy missing after idempotent Create: %v", err)
	}
	if err := manager.Delete(context.Background(), "demo", "test"); err != nil {
		t.Fatalf("Delete returned an error: %v", err)
	}
	if err := manager.Delete(context.Background(), "demo", "test"); err != nil {
		t.Fatalf("idempotent Delete returned an error: %v", err)
	}
	if _, err := client.NetworkingV1().NetworkPolicies("test").Get(context.Background(), "h-demo-isolation", metav1.GetOptions{}); err == nil {
		t.Fatal("NetworkPolicy still exists after Delete")
	}
}

func TestReconcileRestoresMissingNetworkPolicy(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "test")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "")
	client := fake.NewSimpleClientset()
	manager := New(client)
	if err := manager.Create(context.Background(), "demo", "test", []string{"ssh"}); err != nil {
		t.Fatalf("Create returned an error: %v", err)
	}
	if err := client.NetworkingV1().NetworkPolicies("test").Delete(context.Background(), "h-demo-isolation", metav1.DeleteOptions{}); err != nil && !k8serrors.IsNotFound(err) {
		t.Fatalf("delete test policy: %v", err)
	}
	if err := manager.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile returned an error: %v", err)
	}
	if _, err := client.NetworkingV1().NetworkPolicies("test").Get(context.Background(), "h-demo-isolation", metav1.GetOptions{}); err != nil {
		t.Fatalf("Reconcile did not restore NetworkPolicy: %v", err)
	}
}

func TestManagerCreateReportsNetworkPolicyRollbackErrors(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "test")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "")
	client := fake.NewSimpleClientset()
	client.PrependReactor("create", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("pod create failed")
	})
	client.PrependReactor("delete", "networkpolicies", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("networkpolicy rollback failed")
	})

	err := New(client).Create(context.Background(), "demo", "test", []string{"ssh"})
	if err == nil || !strings.Contains(err.Error(), "pod create failed") || !strings.Contains(err.Error(), "networkpolicy rollback failed") {
		t.Fatalf("Create error = %v, want pod and NetworkPolicy rollback failures", err)
	}
}

func managedTestPod(name, namespace, userName string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: namespace, Labels: labels(name, userName),
	}}
}

func protocolPtr(protocol corev1.Protocol) *corev1.Protocol { return &protocol }
func intstrPtr(port intstr.IntOrString) *intstr.IntOrString { return &port }
