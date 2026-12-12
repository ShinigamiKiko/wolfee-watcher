package k8s

import (
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

func (pc *PodCache) expire() {
	pc.mu.Lock()
	cutoff := time.Now().Add(-podTTL)
	removed := false
	for id, last := range pc.seen {
		if last.Before(cutoff) {
			delete(pc.seen, id)
			delete(pc.cache, id)
			removed = true
		}
	}
	if removed {
		pc.prefixes = nil
		for id := range pc.cache {
			pc.indexPrefix(id)
		}
	}
	for id, until := range pc.misses {
		if time.Now().After(until) {
			delete(pc.misses, id)
		}
	}
	pc.mu.Unlock()
}

func (pc *PodCache) rememberPod(pod *corev1.Pod) { pc.remember(pod, false) }

func (pc *PodCache) remember(pod *corev1.Pod, deleted bool) {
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
	now := time.Now()
	changed := false
	for id, entry := range indexed {
		if previous, ok := pc.cache[id]; !ok || previous != entry {
			changed = true
			pc.indexPrefix(id)
		}
		pc.cache[id] = entry
		pc.seen[id] = now
		delete(pc.misses, id)
	}
	if changed {
		close(pc.changed)
		pc.changed = make(chan struct{})
	}
	pc.mu.Unlock()
	if pc.journal != nil {
		pc.journal.record(pc, indexed, now, deleted)
	}
}

func indexContainerID(m map[string]PodInfo, raw string, info PodInfo) {
	id := containerKey(raw)
	if id != "" {
		m[id] = info
	}
}

func containerKey(id string) string {
	if idx := strings.Index(id, "://"); idx >= 0 {
		id = id[idx+3:]
	}
	return id
}

// Some Tracee formats use a 12-character prefix. Resolve only unambiguous
// prefixes, never alias two distinct full IDs in the persistent cache.
func (pc *PodCache) indexPrefix(id string) {
	if len(id) <= 12 {
		return
	}
	if pc.prefixes == nil {
		pc.prefixes = make(map[string]string)
	}
	p := id[:12]
	if previous, ok := pc.prefixes[p]; ok && previous != id {
		pc.prefixes[p] = ""
		return
	}
	pc.prefixes[p] = id
}

func (pc *PodCache) lookup(id string) (PodInfo, bool) {
	if len(id) == 12 {
		if full, ok := pc.prefixes[id]; ok {
			id = full
		}
	}
	info, ok := pc.cache[id]
	return info, ok
}
