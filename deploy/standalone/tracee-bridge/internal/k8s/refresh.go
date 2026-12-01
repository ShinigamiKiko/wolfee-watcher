package k8s

import (
	"context"
	"log"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func (pc *PodCache) refresh() {
	if pc.cs == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pods, err := pc.cs.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		log.Printf("[podcache] refresh error: %v", err)
		return
	}

	for _, pod := range pods.Items {
		pc.rememberPod(&pod)
	}

	pc.mu.Lock()
	cutoff := time.Now().Add(-24 * time.Hour)
	for id, last := range pc.seen {
		if last.Before(cutoff) {
			delete(pc.seen, id)
			delete(pc.cache, id)
		}
	}
	for id, until := range pc.misses {
		if time.Now().After(until) {
			delete(pc.misses, id)
		}
	}
	count := len(pc.cache)
	pc.mu.Unlock()
	log.Printf("[podcache] refreshed — %d containers indexed", count)
}

func (pc *PodCache) rememberPod(pod *corev1.Pod) {
	info := PodInfo{PodName: pod.Name, Namespace: pod.Namespace, NodeName: pod.Spec.NodeName, PodUID: string(pod.UID)}
	indexed := make(map[string]PodInfo)
	for _, statuses := range [][]corev1.ContainerStatus{pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses, pod.Status.EphemeralContainerStatuses} {
		for _, status := range statuses {
			indexContainerID(indexed, status.ContainerID, info)
			if status.LastTerminationState.Terminated != nil {
				indexContainerID(indexed, status.LastTerminationState.Terminated.ContainerID, info)
			}
		}
	}
	if len(indexed) == 0 {
		return
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	changed := false
	for id, entry := range indexed {
		if previous, ok := pc.cache[id]; !ok || previous != entry {
			changed = true
		}
		pc.cache[id] = entry
		pc.seen[id] = time.Now()
		delete(pc.misses, id)
	}
	if changed {
		close(pc.changed)
		pc.changed = make(chan struct{})
	}
}

func indexContainerID(m map[string]PodInfo, raw string, info PodInfo) {
	id := raw
	if idx := strings.Index(id, "://"); idx >= 0 {
		id = id[idx+3:]
	}
	if id != "" {
		m[shortID(id)] = info
	}
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
