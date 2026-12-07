package alerter

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
)

func TestEffectiveContainerUser(t *testing.T) {
	root, user := int64(0), int64(1000)
	yes, no := true, false
	for _, tc := range []struct {
		name      string
		pod       *corev1.PodSecurityContext
		container *corev1.SecurityContext
		detail    string
	}{
		{"inherit root", &corev1.PodSecurityContext{RunAsUser: &root}, nil, "runAsUser=0"},
		{"override root", &corev1.PodSecurityContext{RunAsUser: &root}, &corev1.SecurityContext{RunAsUser: &user, RunAsNonRoot: &no}, ""},
		{"inherit guarantee", &corev1.PodSecurityContext{RunAsNonRoot: &yes}, nil, ""},
		{"override guarantee", &corev1.PodSecurityContext{RunAsNonRoot: &yes}, &corev1.SecurityContext{RunAsNonRoot: &no}, "no non-root UID"},
		{"unspecified", nil, nil, "no non-root UID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := workloadRef{spec: corev1.PodSpec{SecurityContext: tc.pod, Containers: []corev1.Container{{Name: "api", SecurityContext: tc.container}}}}
			detail, found := evalWorkloadCheck("no-root", w)
			if found != (tc.detail != "") || !strings.Contains(detail, tc.detail) {
				t.Errorf("got %q %v", detail, found)
			}
		})
	}
}

func TestEffectiveSeccomp(t *testing.T) {
	unconfined := &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}
	confined := &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}
	w := workloadRef{spec: corev1.PodSpec{SecurityContext: &corev1.PodSecurityContext{SeccompProfile: unconfined}, Containers: []corev1.Container{{Name: "api", SecurityContext: &corev1.SecurityContext{SeccompProfile: confined}}}}}
	if detail, found := evalWorkloadCheck("no-seccomp-unconfined", w); found {
		t.Fatal(detail)
	}
	w.spec.InitContainers = []corev1.Container{{Name: "init"}}
	if detail, found := evalWorkloadCheck("no-seccomp-unconfined", w); !found || !strings.Contains(detail, "init") {
		t.Fatalf("missing inherited profile: %q", detail)
	}
}

func TestRegistryPortsAndImageTags(t *testing.T) {
	for img, want := range map[string]bool{"app": true, "registry:5000/team/app": true, "registry:5000/team/app:latest": true, "registry:5000/team/app:v2": false, "app:latest@sha256:" + strings.Repeat("a", 64): false} {
		w := workloadRef{spec: corev1.PodSpec{Containers: []corev1.Container{{Image: img}}}}
		if _, got := evalWorkloadCheck("no-latest-tag", w); got != want {
			t.Errorf("%s: got %v", img, got)
		}
	}
}

func TestNetworkPolicyAllowAll(t *testing.T) {
	for _, tc := range []struct {
		spec            netv1.NetworkPolicySpec
		ingress, egress bool
	}{
		{netv1.NetworkPolicySpec{}, true, false},
		{netv1.NetworkPolicySpec{Egress: []netv1.NetworkPolicyEgressRule{{}}}, true, true},
		{netv1.NetworkPolicySpec{PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeIngress}, Egress: []netv1.NetworkPolicyEgressRule{{}}}, true, false},
		{netv1.NetworkPolicySpec{PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeEgress}, Ingress: []netv1.NetworkPolicyIngressRule{{}}}, false, true},
	} {
		if appliesToDirection(tc.spec, netv1.PolicyTypeIngress) != tc.ingress || appliesToDirection(tc.spec, netv1.PolicyTypeEgress) != tc.egress {
			t.Errorf("wrong directions for %+v", tc.spec)
		}
	}
	for _, tc := range []struct {
		block netv1.IPBlock
		want  bool
	}{
		{netv1.IPBlock{CIDR: "0.0.0.0/0"}, true}, {netv1.IPBlock{CIDR: "::/0"}, true},
		{netv1.IPBlock{CIDR: "10.0.0.0/8"}, false}, {netv1.IPBlock{CIDR: "::/0", Except: []string{"fc00::/7"}}, false},
	} {
		peers := []netv1.NetworkPolicyPeer{{IPBlock: &tc.block}}
		if unrestrictedRule(peers, nil) != tc.want || unrestrictedRule(peers, []netv1.NetworkPolicyPort{{}}) {
			t.Errorf("wrong rule result for %+v", tc.block)
		}
	}
}
