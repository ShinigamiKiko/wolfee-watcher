package enricher

import (
	"context"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"testing"
)

func TestPodRefreshResolvesSharedOwnerOnce(t *testing.T) {
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "rs", Namespace: "ns", OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "web"}}}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "one", Namespace: "ns", OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rs"}}}}
	other := pod.DeepCopy()
	other.Name = "two"
	client := fake.NewSimpleClientset(rs, pod, other)
	e := New(client)
	e.refreshPods(context.Background())
	calls := 0
	for _, a := range client.Actions() {
		if a.Matches("get", "replicasets") {
			calls++
		}
	}
	if calls != 1 || e.pods["ns/one"].Deployment != "web" || e.pods["ns/two"].Deployment != "web" {
		t.Fatalf("owner calls %d, pods %#v", calls, e.pods)
	}
}
