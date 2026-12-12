package k8s

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"os"
	"testing"
	"time"
)

func TestRecoverDeletedContainersAfterRestart(t *testing.T) {
	base := t.TempDir()
	pc := testCache()
	pc.restore(base)
	remember := func(id, uid string) {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "temporary", Namespace: "test", UID: types.UID(uid)}, Spec: corev1.PodSpec{NodeName: "node"}, Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{ContainerID: "containerd://" + id}}}}
		pc.remember(p, true)
	}
	remember("123456789012a", "old")
	f, err := os.OpenFile(pc.journal.path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString("{\"broken\":"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	remember("123456789012b", "new")
	pc = testCache()
	pc.restore(base)
	for id, uid := range map[string]string{"123456789012a": "old", "123456789012b": "new"} {
		if info, ok := pc.Lookup("containerd://" + id); !ok || info.PodUID != uid {
			t.Fatalf("restored %v %v", info, ok)
		}
		pc.seen[id] = time.Now().Add(-25 * time.Hour)
	}
	if _, ok := pc.Lookup("123456789012"); ok {
		t.Fatal("ambiguous prefix attributed")
	}
	if err := pc.journal.compact(pc); err != nil {
		t.Fatal(err)
	}
	pc = testCache()
	pc.restore(base)
	if len(pc.cache) != 0 {
		t.Fatal("expired pod survived compaction")
	}
}
