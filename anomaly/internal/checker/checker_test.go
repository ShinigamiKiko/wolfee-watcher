package checker

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func denyEgress(ns, name string, sel map[string]string) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: sel},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		},
	}
}

func TestCheck_PerNamespaceCache(t *testing.T) {
	client := fake.NewSimpleClientset(denyEgress("a", "deny-all", nil))
	chk := New(client)
	ctx := context.Background()

	if r, _ := chk.Check(ctx, "a", map[string]string{"x": "y"}, Destination{IP: "8.8.8.8", Port: 443, Protocol: "TCP"}); r != Blocked {
		t.Fatalf("ns a deny-all: want Blocked, got %v", r)
	}
	if r, _ := chk.Check(ctx, "b", map[string]string{"x": "y"}, Destination{IP: "8.8.8.8", Port: 443, Protocol: "TCP"}); r != Allowed {
		t.Fatalf("ns b has no policy but got %v - policies leaked across namespaces", r)
	}
}

func TestCheck_PodSelectorMatching(t *testing.T) {
	client := fake.NewSimpleClientset(denyEgress("c", "deny-web-egress", map[string]string{"app": "web"}))
	chk := New(client)
	ctx := context.Background()

	if r, _ := chk.Check(ctx, "c", map[string]string{"app": "web"}, Destination{IP: "8.8.8.8", Port: 443, Protocol: "TCP"}); r != Blocked {
		t.Fatalf("selected pod (app=web): want Blocked, got %v", r)
	}
	if r, _ := chk.Check(ctx, "c", map[string]string{"app": "db"}, Destination{IP: "8.8.8.8", Port: 443, Protocol: "TCP"}); r != Allowed {
		t.Fatalf("non-selected pod (app=db): want Allowed, got %v - podSelector ignored", r)
	}
}

func TestEgressIsolationAndDestination(t *testing.T) {
	named := intstr.FromString("db")
	first := intstr.FromInt32(8000)
	last := int32(8010)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "backend", Labels: map[string]string{"app": "db"}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Ports: []corev1.ContainerPort{{Name: "db", ContainerPort: 5432, Protocol: "TCP"}}}}},
		Status:     corev1.PodStatus{PodIP: "10.1.1.2", PodIPs: []corev1.PodIP{{IP: "10.1.1.2"}, {IP: "fd00::2"}}},
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "backend", Labels: map[string]string{"tier": "private"}}}
	p := denyEgress("src", "allow", nil)
	db := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}
	private := &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "private"}}
	p.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{
		{To: []networkingv1.NetworkPolicyPeer{{PodSelector: db, NamespaceSelector: private}}, Ports: []networkingv1.NetworkPolicyPort{{Port: &named}}},
		{To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.2.0.0/16", Except: []string{"10.2.1.0/24"}}}}, Ports: []networkingv1.NetworkPolicyPort{{Port: &first, EndPort: &last}}},
	}
	ingress := denyEgress("in", "ingress-only", nil)
	ingress.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	client := fake.NewSimpleClientset(p, ingress, pod, ns)
	chk := New(client)
	for _, tc := range []struct {
		ns, ip   string
		port     int
		protocol corev1.Protocol
		service  bool
		want     Result
	}{
		{"src", "10.1.1.2", 5432, "TCP", false, Allowed},
		{"src", "fd00::2", 5432, "TCP", false, Allowed},
		{"src", "10.1.1.2", 5432, "UDP", false, Blocked},
		{"src", "10.1.1.2", 1234, "TCP", false, Blocked},
		{"src", "10.2.1.99", 8009, "TCP", false, Blocked},
		{"src", "10.2.2.99", 8010, "TCP", false, Allowed},
		{"src", "10.2.2.99", 8011, "TCP", false, Blocked},
		{"src", "192.0.2.1", 5432, "TCP", false, Blocked},
		{"src", "10.3.0.1", 5432, "TCP", true, Unknown},
		{"in", "192.0.2.1", 443, "TCP", false, Allowed},
	} {
		got, err := chk.Check(context.Background(), tc.ns, nil, Destination{tc.ip, tc.port, tc.protocol, tc.service})
		if got != tc.want || (err != nil) != (tc.want == Unknown) {
			t.Errorf("%+v: got %v, %v", tc, got, err)
		}
	}
	for _, tc := range []struct{ pod, namespace *metav1.LabelSelector }{
		{db, nil},
		{db, &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "other"}}},
		{&metav1.LabelSelector{MatchLabels: map[string]string{"app": "other"}}, private},
	} {
		p.Spec.Egress[0].To = []networkingv1.NetworkPolicyPeer{{PodSelector: tc.pod, NamespaceSelector: tc.namespace}}
		c := New(fake.NewSimpleClientset(p, pod, ns))
		if got, err := c.Check(context.Background(), "src", nil, Destination{IP: "10.1.1.2", Port: 5432, Protocol: "TCP"}); got != Blocked || err != nil {
			t.Errorf("peer %+v: %s %v", tc, got, err)
		}
	}
	client.PrependReactor("list", "networkpolicies", func(ktesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("unavailable") })
	if got, err := chk.Check(context.Background(), "uncached", nil, Destination{IP: "192.0.2.1"}); got != Unknown || err == nil {
		t.Fatalf("cold cache: %s, %v", got, err)
	}
}
