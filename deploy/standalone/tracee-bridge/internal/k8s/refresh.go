package k8s

import (
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

func (pc *PodCache) expire() {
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
	pc.mu.Unlock()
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
