package enricher

import (
	"context"
	"log/slog"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	cacheTTL        = 30 * time.Second
	podRefetchEvery = 5 * time.Second
	podIPPollEvery  = 300 * time.Millisecond
	podMissCap      = 4096
)

type PodInfo struct {
	Deployment     string
	Node           string
	Namespace      string
	PodIP          string
	UID            string
	Labels         map[string]string
	ServiceAccount string
}

type SvcInfo struct {
	Name      string
	Namespace string
	Selector  map[string]string
}

type Enricher struct {
	watched *resourceCache
	client  kubernetes.Interface

	refreshPodMu sync.Mutex
	muPods       sync.RWMutex
	pods         map[string]PodInfo
	podsAt       time.Time

	muMiss sync.Mutex
	missAt map[string]time.Time

	muSvcs sync.RWMutex
	svcs   map[string]SvcInfo
	svcsAt time.Time
}

func New(client kubernetes.Interface) *Enricher {
	return &Enricher{
		client: client,
		pods:   make(map[string]PodInfo),
		missAt: make(map[string]time.Time),
		svcs:   make(map[string]SvcInfo),
	}
}

func (e *Enricher) Pod(ctx context.Context, ns, podName string) PodInfo {
	return e.PodByUID(ctx, ns, podName, "")
}

func (e *Enricher) PodByUID(ctx context.Context, ns, podName, uid string) PodInfo {
	e.refreshPods(ctx)

	e.muPods.RLock()
	info, ok := e.pods[ns+"/"+podName]
	e.muPods.RUnlock()

	stale := ok && uid != "" && info.UID != uid
	if !ok || info.PodIP == "" || stale {
		if fresh, found := e.fetchPod(ctx, ns, podName, uid); found {
			return fresh
		}
	}
	if ok && !stale {
		return info
	}

	return PodInfo{
		Deployment: podIdentity(podName, uid),
		UID:        uid,
		Namespace:  ns,
	}
}

func (e *Enricher) fetchPod(ctx context.Context, ns, podName, uid string) (PodInfo, bool) {
	key := ns + "/" + podName
	missKey := key + "/" + uid
	e.muMiss.Lock()
	if at, ok := e.missAt[missKey]; ok && time.Since(at) < podRefetchEvery {
		e.muMiss.Unlock()
		return PodInfo{}, false
	}
	e.missAt[missKey] = time.Now()
	if len(e.missAt) > podMissCap {
		for k, at := range e.missAt {
			if time.Since(at) >= podRefetchEvery {
				delete(e.missAt, k)
			}
		}
	}
	e.muMiss.Unlock()

	pod, err := e.client.CoreV1().Pods(ns).Get(ctx, podName, metav1.GetOptions{})
	if err != nil || pod.Status.PodIP == "" || (uid != "" && string(pod.UID) != uid) {
		return PodInfo{}, false
	}
	info := e.describePod(ctx, pod, nil)
	e.muPods.Lock()
	e.pods[key] = info
	e.muPods.Unlock()
	return info, true
}

func (e *Enricher) WaitPodIP(ctx context.Context, ns, podName, uid string, wait time.Duration) (PodInfo, bool) {
	deadline := time.Now().Add(wait)
	for {
		pod, err := e.client.CoreV1().Pods(ns).Get(ctx, podName, metav1.GetOptions{})
		if err == nil && (uid == "" || string(pod.UID) == uid) && pod.Status.PodIP != "" {
			info := e.describePod(ctx, pod, nil)
			e.muPods.Lock()
			e.pods[ns+"/"+podName] = info
			e.muPods.Unlock()
			return info, true
		}
		if time.Now().After(deadline) {
			return PodInfo{}, false
		}
		select {
		case <-ctx.Done():
			return PodInfo{}, false
		case <-time.After(podIPPollEvery):
		}
	}
}

func (e *Enricher) IP(ctx context.Context, ip string) (SvcInfo, bool) {
	e.refreshSvcs(ctx)
	e.muSvcs.RLock()
	info, ok := e.svcs[ip]
	e.muSvcs.RUnlock()
	return info, ok
}

func (e *Enricher) refreshPods(ctx context.Context) {
	e.refreshPodMu.Lock()
	defer e.refreshPodMu.Unlock()
	e.muPods.RLock()
	stale := time.Since(e.podsAt) > cacheTTL
	e.muPods.RUnlock()
	if !stale {
		return
	}

	list, err := e.listPods(ctx)
	if err != nil {
		slog.Error("pod_list_failed", "component", "anomaly-detector/enricher", "error", err)
		return
	}

	fresh := make(map[string]PodInfo, len(list.Items))
	owners := make(map[string]string)
	for i := range list.Items {
		pod := &list.Items[i]
		fresh[pod.Namespace+"/"+pod.Name] = e.describePod(ctx, pod, owners)
	}

	e.muPods.Lock()
	e.pods = fresh
	e.podsAt = time.Now()
	e.muPods.Unlock()

	slog.Info("pod_cache_refreshed", "component", "anomaly-detector/enricher", "pods", len(fresh))
}

func (e *Enricher) refreshSvcs(ctx context.Context) {
	e.muSvcs.RLock()
	stale := time.Since(e.svcsAt) > cacheTTL
	e.muSvcs.RUnlock()
	if !stale {
		return
	}

	e.muSvcs.Lock()
	if time.Since(e.svcsAt) < cacheTTL {
		e.muSvcs.Unlock()
		return
	}
	e.muSvcs.Unlock()

	list, err := e.listServices(ctx)
	if err != nil {
		slog.Error("service_list_failed", "component", "anomaly-detector/enricher", "error", err)
		return
	}

	fresh := make(map[string]SvcInfo, len(list.Items))
	for _, svc := range list.Items {
		ip := svc.Spec.ClusterIP
		if ip == "" || ip == "None" {
			continue
		}
		info := SvcInfo{
			Name:      svc.Name,
			Namespace: svc.Namespace,
			Selector:  svc.Spec.Selector,
		}
		fresh[ip] = info
		for _, addr := range svc.Spec.ClusterIPs {
			fresh[addr] = info
		}
	}

	for _, svc := range list.Items {
		for _, ing := range svc.Status.LoadBalancer.Ingress {
			if ing.IP != "" {
				fresh[ing.IP] = SvcInfo{Name: svc.Name, Namespace: svc.Namespace}
			}
		}
		for _, eip := range svc.Spec.ExternalIPs {
			if eip != "" {
				fresh[eip] = SvcInfo{Name: svc.Name, Namespace: svc.Namespace}
			}
		}
	}

	e.muSvcs.Lock()
	e.svcs = fresh
	e.svcsAt = time.Now()
	e.muSvcs.Unlock()

	slog.Info("service_cache_refreshed", "component", "anomaly-detector/enricher", "services", len(fresh))
}

func (e *Enricher) StartBackgroundRefresh(ctx context.Context) {
	go func() {
		t := time.NewTicker(cacheTTL / 2)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				e.refreshPods(ctx)
				e.refreshSvcs(ctx)
			}
		}
	}()
}

// A name alone cannot identify a controller. In particular, stripping the
// last two segments collapses orders-api-0 and orders-db-0 into "orders".
func DeploymentFromPod(name string) string { return name }

func podIdentity(name, uid string) string {
	name = "Pod:" + DeploymentFromPod(name)
	if uid != "" {
		name += "@" + uid
	}
	return name
}

func controller(refs []metav1.OwnerReference) *metav1.OwnerReference {
	for i := range refs {
		if refs[i].Controller != nil && *refs[i].Controller {
			return &refs[i]
		}
	}
	// Older metadata proxies omit Controller. A single unambiguous owner
	// can still be resolved, unlike a list of unrelated references.
	if len(refs) == 1 && refs[0].Controller == nil {
		return &refs[0]
	}
	return nil
}

func (e *Enricher) describePod(ctx context.Context, pod *corev1.Pod, owners map[string]string) PodInfo {
	return PodInfo{
		Deployment: e.workload(ctx, pod, owners),
		Node:       pod.Spec.NodeName, Namespace: pod.Namespace, PodIP: pod.Status.PodIP,
		UID: string(pod.UID), Labels: pod.Labels, ServiceAccount: pod.Spec.ServiceAccountName,
	}
}

func (e *Enricher) workload(ctx context.Context, pod *corev1.Pod, owners map[string]string) string {
	ref := controller(pod.OwnerReferences)
	if ref == nil || ref.Name == "" || ref.Kind == "" {
		return podIdentity(pod.Name, string(pod.UID))
	}
	// Preserve existing Deployment keys. Type-qualify other owners to avoid
	// collisions with a Deployment of the same name in this namespace.
	switch ref.Kind {
	case "Deployment":
		return ref.Name
	case "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicationController":
		return ref.Kind + ":" + ref.Name
	case "ReplicaSet":
		key := pod.Namespace + "/" + ref.Name + "@" + string(ref.UID)
		if owner, ok := owners[key]; ok {
			return owner
		}
		owner := "ReplicaSet:" + ref.Name
		rs, err := e.replicaSet(ctx, pod.Namespace, ref.Name)
		if err == nil && (ref.UID == "" || ref.UID == rs.UID) {
			if parent := controller(rs.OwnerReferences); parent != nil && parent.Kind == "Deployment" && parent.Name != "" {
				owner = parent.Name
			}
		} else if ref.UID != "" {
			owner += "@" + string(ref.UID)
		}
		if owners != nil {
			owners[key] = owner
		}
		return owner
	default:
		return podIdentity(pod.Name, string(pod.UID))
	}
}

func (e *Enricher) PodIPsMatching(ctx context.Context, ns string, sel map[string]string) []string {
	if len(sel) == 0 {
		return nil
	}
	e.refreshPods(ctx)
	e.muPods.RLock()
	defer e.muPods.RUnlock()
	var out []string
	for _, p := range e.pods {
		if p.Namespace != ns || p.PodIP == "" {
			continue
		}
		match := true
		for k, v := range sel {
			if p.Labels[k] != v {
				match = false
				break
			}
		}
		if match {
			out = append(out, p.PodIP)
		}
	}
	return out
}
