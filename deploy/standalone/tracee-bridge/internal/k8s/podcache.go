package k8s

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
	metricsclient "k8s.io/metrics/pkg/client/clientset/versioned"
)

type PodInfo struct {
	PodName   string
	Namespace string
	NodeName  string
	PodUID    string
}

type PodCache struct {
	journal  *podJournal
	prefixes map[string]string
	mu       sync.RWMutex
	cache    map[string]PodInfo
	seen     map[string]time.Time
	misses   map[string]time.Time
	changed  chan struct{}
	cs       *kubernetes.Clientset
	mc       *metricsclient.Clientset
	restCfg  *rest.Config
}

var systemNamespaces = map[string]bool{
	"kube-system":     true,
	"kube-public":     true,
	"kube-node-lease": true,
	"calico-system":   true,
	"cilium":          true,
	"cert-manager":    true,
	"monitoring":      true,
	"ingress-nginx":   true,
}

func New(ctx context.Context) *PodCache {
	pc := &PodCache{cache: make(map[string]PodInfo), seen: make(map[string]time.Time), misses: make(map[string]time.Time), changed: make(chan struct{})}

	if base := os.Getenv("DELIVERY_SPOOL_DIR"); base != "" {
		pc.restore(base)
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		home, _ := os.UserHomeDir()
		kc := filepath.Join(home, ".kube", "config")
		if ev := os.Getenv("KUBECONFIG"); ev != "" {
			kc = ev
		}
		cfg, err = clientcmd.BuildConfigFromFlags("", kc)
		if err != nil {
			log.Printf("[podcache] K8s API unavailable — pod enrichment disabled: %v", err)
			return pc
		}
	}
	pc.restCfg = cfg

	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		log.Printf("[podcache] K8s client error: %v", err)
		return pc
	}
	pc.cs = cs

	mc, err := metricsclient.NewForConfig(cfg)
	if err == nil {
		pc.mc = mc
	}

	watcher := cache.NewSharedIndexInformer(cache.NewListWatchFromClient(cs.CoreV1().RESTClient(), "pods", metav1.NamespaceAll, fields.Everything()), &corev1.Pod{}, 8*time.Hour, cache.Indexers{})
	_, _ = watcher.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			if pod, ok := obj.(*corev1.Pod); ok {
				pc.rememberPod(pod)
			}
		},
		UpdateFunc: func(_, obj interface{}) {
			if pod, ok := obj.(*corev1.Pod); ok {
				pc.rememberPod(pod)
			}
		},
		DeleteFunc: func(obj any) {
			if tomb, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = tomb.Obj
			}
			if pod, ok := obj.(*corev1.Pod); ok {
				// Late runtime events may arrive after their pod was deleted.
				pc.remember(pod, true)
			}
		},
	})
	go watcher.Run(ctx.Done())
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pc.expire()
			}
		}
	}()

	log.Printf("[podcache] started — watching all pods for container enrichment")
	return pc
}

// WaitForUnknown gives the Kubernetes API time to report a newly started
// container. Unknown non-Kubernetes containers must not stall every batch.
func (pc *PodCache) WaitForUnknown(ctx context.Context, ids []string, timeout time.Duration) {
	if pc.cs == nil || len(ids) == 0 {
		return
	}
	now := time.Now()
	pc.mu.Lock()
	waiting := make(map[string]struct{})
	for _, raw := range ids {
		id := containerKey(raw)
		if id == "" {
			continue
		}
		if _, ok := pc.lookup(id); ok {
			continue
		}
		if until := pc.misses[id]; now.Before(until) {
			continue
		}
		pc.misses[id] = now.Add(time.Minute)
		waiting[id] = struct{}{}
	}
	pc.mu.Unlock()
	if len(waiting) == 0 {
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		pc.mu.RLock()
		remaining := 0
		for id := range waiting {
			if _, ok := pc.lookup(id); !ok {
				remaining++
			}
		}
		changed := pc.changed
		pc.mu.RUnlock()
		if remaining == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case <-changed:
		}
	}
}

type ComponentStatus struct {
	Alive int32  `json:"alive"`
	Total int32  `json:"total"`
	Kind  string `json:"kind"`
	Found bool   `json:"found"`
}

func (pc *PodCache) ComponentStatus(ns, name, kind string) ComponentStatus {
	out := ComponentStatus{Kind: kind}
	if pc.cs == nil || ns == "" || name == "" {
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	switch kind {
	case "deployment":
		d, err := pc.cs.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return out
		}
		out.Alive = d.Status.ReadyReplicas
		if d.Spec.Replicas != nil {
			out.Total = *d.Spec.Replicas
		} else {
			out.Total = d.Status.Replicas
		}
		out.Found = true
	case "daemonset":
		d, err := pc.cs.AppsV1().DaemonSets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return out
		}
		out.Alive = d.Status.NumberReady
		out.Total = d.Status.DesiredNumberScheduled
		out.Found = true
	case "statefulset":
		s, err := pc.cs.AppsV1().StatefulSets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return out
		}
		out.Alive = s.Status.ReadyReplicas
		if s.Spec.Replicas != nil {
			out.Total = *s.Spec.Replicas
		} else {
			out.Total = s.Status.Replicas
		}
		out.Found = true
	}
	return out
}

func (pc *PodCache) Lookup(containerID string) (PodInfo, bool) {
	if containerID == "" {
		return PodInfo{}, false
	}
	pc.mu.RLock()
	info, ok := pc.lookup(containerKey(containerID))
	pc.mu.RUnlock()
	return info, ok
}

func (pc *PodCache) Enrich(containerID string, podName, namespace, node, podUID *string) bool {
	info, ok := pc.Lookup(containerID)
	if !ok || (*node != "" && *node != info.NodeName) || (*podName != "" && *podName != info.PodName) || (*namespace != "" && *namespace != info.Namespace) || (*podUID != "" && *podUID != info.PodUID) {
		return false
	}
	if *podName == "" {
		*podName = info.PodName
	}
	if *namespace == "" {
		*namespace = info.Namespace
	}
	if *node == "" {
		*node = info.NodeName
	}
	if *podUID == "" {
		*podUID = info.PodUID
	}
	return true
}

func (pc *PodCache) IsSystemNS(ns string) bool {
	return systemNamespaces[ns]
}
