package k8s

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

func testCache() *PodCache {
	return &PodCache{cache: make(map[string]PodInfo), seen: make(map[string]time.Time), misses: make(map[string]time.Time), changed: make(chan struct{}), cs: &kubernetes.Clientset{}}
}

func TestWaitingBatchGetsNewContainerMetadata(t *testing.T) {
	pc := testCache()
	done := make(chan struct{})
	go func() {
		pc.WaitForUnknown(context.Background(), []string{"abcdef1234567890"}, time.Second)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	pc.rememberPod(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "workload", Namespace: "app"}, Spec: corev1.PodSpec{NodeName: "node-a"}, Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{ContainerID: "containerd://abcdef1234567890"}}}})
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("metadata update did not wake waiting batch")
	}
	info, ok := pc.Lookup("abcdef1234567890")
	if !ok || info.PodName != "workload" || info.Namespace != "app" {
		t.Fatalf("unexpected metadata: %+v, %v", info, ok)
	}
}

func TestUnknownContainerWaitIsBoundedAndNotRepeated(t *testing.T) {
	pc := testCache()
	start := time.Now()
	pc.WaitForUnknown(context.Background(), []string{"unmatched"}, 25*time.Millisecond)
	if time.Since(start) < 20*time.Millisecond {
		t.Fatal("first miss did not wait")
	}
	start = time.Now()
	pc.WaitForUnknown(context.Background(), []string{"unmatched"}, time.Second)
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("repeated miss blocked delivery")
	}
}

func TestPreviousContainerIDIsRemembered(t *testing.T) {
	pc := testCache()
	pc.rememberPod(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "n"}, Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{ContainerID: "containerd://new-container-id", LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ContainerID: "containerd://old-container-id"}}}}}})
	if _, ok := pc.Lookup("old-container-id"); !ok {
		t.Fatal("previous container was not indexed")
	}
}

func TestRecreatedPodRetainsDistinctUIDs(t *testing.T) {
	pc := testCache()
	for _, item := range []struct{ uid, id string }{{"pod-old", "old-container-id"}, {"pod-new", "new-container-id"}} {
		pc.rememberPod(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "same-name", Namespace: "app", UID: types.UID(item.uid)}, Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{ContainerID: "containerd://" + item.id}}}})
	}
	old, _ := pc.Lookup("old-container-id")
	current, _ := pc.Lookup("new-container-id")
	if old.PodUID != "pod-old" || current.PodUID != "pod-new" {
		t.Fatalf("pod UIDs mixed: %+v %+v", old, current)
	}
}

func TestEnrichRejectsOtherNode(t *testing.T) {
	pc := &PodCache{cache: map[string]PodInfo{"id": {PodName: "api", Namespace: "ns-a", NodeName: "node-a", PodUID: "uid-a"}}}
	var pod, ns, uid string
	node := "node-b"
	if pc.Enrich("id", &pod, &ns, &node, &uid) || pod != "" || ns != "" || uid != "" {
		t.Fatalf("cross-node attribution %s/%s", ns, pod)
	}
	node = "node-a"
	if !pc.Enrich("id", &pod, &ns, &node, &uid) || pod != "api" || ns != "ns-a" || uid != "uid-a" {
		t.Fatal("matching node did not restore pod identity")
	}
}
