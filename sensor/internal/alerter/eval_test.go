package alerter

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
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
