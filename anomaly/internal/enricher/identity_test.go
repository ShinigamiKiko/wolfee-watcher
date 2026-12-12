package enricher

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"testing"
	"time"
)

func TestWorkloadIdentityAndPodReuse(t *testing.T) {
	pod := func(name, kind, owner string) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", UID: types.UID(name + "-uid")}, Spec: corev1.PodSpec{NodeName: "new-node"}, Status: corev1.PodStatus{PodIP: "10.0.0.2"}}
		if kind != "" {
			p.OwnerReferences = []metav1.OwnerReference{{Kind: kind, Name: owner}}
		}
		return p
	}
	e := New(fake.NewSimpleClientset(pod("orders-api-0", "StatefulSet", "orders-api"), pod("orders-api-1", "StatefulSet", "orders-api"), pod("orders-db-0", "StatefulSet", "orders-db"), pod("orders-db-other", "Deployment", "orders-db"), pod("some-bare-pod", "", "")))
	a := e.Pod(t.Context(), "ns", "orders-api-0")
	b := e.Pod(t.Context(), "ns", "orders-api-1")
	db := e.Pod(t.Context(), "ns", "orders-db-0")
	dep := e.Pod(t.Context(), "ns", "orders-db-other")
	if a.Deployment != b.Deployment || a.Deployment == db.Deployment || db.Deployment == dep.Deployment || dep.Deployment != "orders-db" {
		t.Fatalf("workloads: %v", e.pods)
	}
	if stale := e.PodByUID(t.Context(), "ns", "orders-api-0", "old-uid"); stale.Node != "" || stale.Deployment == a.Deployment || stale.PodIP != "" {
		t.Fatalf("reused current metadata: %+v", stale)
	}
	fresh, ok := e.WaitPodIP(t.Context(), "ns", "orders-api-0", a.UID, time.Second)
	if !ok || fresh.Deployment != a.Deployment {
		t.Fatalf("wait path changed workload: %+v", fresh)
	}
	if DeploymentFromPod("orders-api-0") == DeploymentFromPod("orders-db-0") {
		t.Fatal("name-only fallback merged pods")
	}
	if got := e.Pod(t.Context(), "ns", "some-bare-pod"); got.Deployment != "Pod:some-bare-pod@some-bare-pod-uid" {
		t.Fatalf("bare pod: %+v", got)
	}
}
