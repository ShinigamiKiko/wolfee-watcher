package collector

import (
	"context"
	"sort"
	"time"

	admregv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"log/slog"
)

func snapshotRows[T any](in cache.SharedIndexInformer) []T {
	keys := in.GetStore().ListKeys()
	sort.Strings(keys)
	rows := make([]T, 0, len(keys))
	for _, key := range keys {
		obj, ok, _ := in.GetStore().GetByKey(key)
		if ok {
			rows = append(rows, *obj.(*T))
		}
	}
	return rows
}

func runInformers(parent context.Context, client kubernetes.Interface, cfg *rest.Config, interval time.Duration, publish func(*Snapshot)) bool {
	ctx, stop := context.WithCancel(parent)
	defer stop()
	f := informers.NewSharedInformerFactory(client, 0)
	changed := make(chan struct{}, 1)
	notify := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	var synced []cache.InformerSynced
	var registrationErr error
	track := func(i cache.SharedIndexInformer) cache.SharedIndexInformer {
		_, err := i.AddEventHandler(cache.ResourceEventHandlerFuncs{AddFunc: func(any) { notify() }, UpdateFunc: func(any, any) { notify() }, DeleteFunc: func(any) { notify() }})
		if err != nil {
			registrationErr = err
		}
		synced = append(synced, i.HasSynced)
		return i
	}
	nodes := track(f.Core().V1().Nodes().Informer())
	pods := track(f.Core().V1().Pods().Informer())
	namespaces := track(f.Core().V1().Namespaces().Informer())
	serviceAccounts := track(f.Core().V1().ServiceAccounts().Informer())
	services := track(f.Core().V1().Services().Informer())
	deployments := track(f.Apps().V1().Deployments().Informer())
	daemonSets := track(f.Apps().V1().DaemonSets().Informer())
	statefulSets := track(f.Apps().V1().StatefulSets().Informer())
	clusterRoles := track(f.Rbac().V1().ClusterRoles().Informer())
	clusterRoleBindings := track(f.Rbac().V1().ClusterRoleBindings().Informer())
	roles := track(f.Rbac().V1().Roles().Informer())
	roleBindings := track(f.Rbac().V1().RoleBindings().Informer())
	networkPolicies := track(f.Networking().V1().NetworkPolicies().Informer())
	mutatingWebhooks := track(f.Admissionregistration().V1().MutatingWebhookConfigurations().Informer())
	validatingWebhooks := track(f.Admissionregistration().V1().ValidatingWebhookConfigurations().Informer())
	secrets := track(f.Core().V1().Secrets().Informer())
	for _, in := range []cache.SharedIndexInformer{nodes, services, deployments, daemonSets, statefulSets} {
		if err := in.SetTransform(func(obj any) (any, error) {
			resource, ok := obj.(runtime.Object)
			if !ok {
				return obj, nil
			}
			copy := resource.DeepCopyObject()
			m, err := meta.Accessor(copy)
			if err != nil {
				return nil, err
			}
			m.SetManagedFields(nil)
			annotations := m.GetAnnotations()
			delete(annotations, "kubectl.kubernetes.io/last-applied-configuration")
			if len(annotations) == 0 {
				annotations = nil
			}
			m.SetAnnotations(annotations)
			return copy, nil
		}); err != nil {
			return false
		}
	}
	// Never retain secret values (including last-applied annotations) in this cache.
	if err := secrets.SetTransform(func(obj any) (any, error) {
		s, ok := obj.(*corev1.Secret)
		if !ok {
			return obj, nil
		}
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: s.Name, Namespace: s.Namespace, ResourceVersion: s.ResourceVersion, UID: s.UID, Labels: s.Labels, CreationTimestamp: s.CreationTimestamp}, Type: s.Type}, nil
	}); err != nil {
		return false
	}
	if err := pods.SetTransform(func(obj any) (any, error) {
		pod, ok := obj.(*corev1.Pod)
		if !ok {
			return obj, nil
		}
		p := pod.DeepCopy()
		stripMeta(&p.ObjectMeta)
		stripPodNoise(p)
		return p, nil
	}); err != nil {
		return false
	}
	var crds cache.SharedIndexInformer
	if cfg != nil {
		dyn, err := dynamic.NewForConfig(cfg)
		if err != nil {
			return false
		}
		df := dynamicinformer.NewDynamicSharedInformerFactory(dyn, 0)
		crds = track(df.ForResource(schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}).Informer())
		if registrationErr != nil {
			return false
		}
		df.Start(ctx.Done())
	}
	if registrationErr != nil {
		return false
	}
	f.Start(ctx.Done())
	syncCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	ready := cache.WaitForCacheSync(syncCtx.Done(), synced...)
	cancel()
	if !ready {
		if ctx.Err() == nil {
			slog.Warn("sensor informer sync timed out; using periodic lists")
		}
		return false
	}
	build := func() {
		s := &Snapshot{CollectedAt: time.Now()}
		s.Nodes = snapshotRows[corev1.Node](nodes)
		s.Pods = snapshotRows[corev1.Pod](pods)
		s.Namespaces = snapshotRows[corev1.Namespace](namespaces)
		s.ServiceAccounts = snapshotRows[corev1.ServiceAccount](serviceAccounts)
		s.Services = snapshotRows[corev1.Service](services)
		s.Deployments = snapshotRows[appsv1.Deployment](deployments)
		s.DaemonSets = snapshotRows[appsv1.DaemonSet](daemonSets)
		s.StatefulSets = snapshotRows[appsv1.StatefulSet](statefulSets)
		s.ClusterRoles = snapshotRows[rbacv1.ClusterRole](clusterRoles)
		s.ClusterRoleBindings = snapshotRows[rbacv1.ClusterRoleBinding](clusterRoleBindings)
		s.Roles = snapshotRows[rbacv1.Role](roles)
		s.RoleBindings = snapshotRows[rbacv1.RoleBinding](roleBindings)
		s.NetworkPolicies = snapshotRows[netv1.NetworkPolicy](networkPolicies)
		s.MutatingWebhooks = snapshotRows[admregv1.MutatingWebhookConfiguration](mutatingWebhooks)
		s.ValidatingWebhooks = snapshotRows[admregv1.ValidatingWebhookConfiguration](validatingWebhooks)
		for _, sec := range snapshotRows[corev1.Secret](secrets) {
			s.Secrets = append(s.Secrets, SecretMeta{Name: sec.Name, Namespace: sec.Namespace, Type: string(sec.Type), Labels: sec.Labels, CreatedAt: sec.CreationTimestamp.Time})
		}
		if crds != nil {
			for _, item := range snapshotRows[unstructured.Unstructured](crds) {
				spec, _ := item.Object["spec"].(map[string]any)
				meta, _ := item.Object["metadata"].(map[string]any)
				names, _ := spec["names"].(map[string]any)
				versionsRaw, _ := spec["versions"].([]any)
				var versions []string
				for _, v := range versionsRaw {
					if vm, ok := v.(map[string]any); ok {
						if name, ok := vm["name"].(string); ok {
							versions = append(versions, name)
						}
					}
				}
				s.CRDs = append(s.CRDs, CRDMeta{
					Name:      getString(meta, "name"),
					Group:     getString(spec, "group"),
					Kind:      getString(names, "kind"),
					Plural:    getString(names, "plural"),
					Scope:     getString(spec, "scope"),
					Versions:  versions,
					CreatedAt: getString(meta, "creationTimestamp"),
				})
			}
		}
		publish(s)
	}
	select {
	case <-changed:
	default:
	}
	build()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var timer *time.Timer
	var debounce <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return true
		case <-changed:
			if debounce == nil {
				timer = time.NewTimer(4 * time.Second)
				debounce = timer.C
			}
		case <-debounce:
			debounce = nil
			build()
		case <-ticker.C:
			if timer != nil {
				timer.Stop()
			}
			debounce = nil
			build()
		}
	}
}
