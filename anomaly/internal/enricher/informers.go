package enricher

import (
	"context"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	apps "k8s.io/client-go/informers/apps/v1"
	core "k8s.io/client-go/informers/core/v1"
)

type resourceCache struct {
	pods     core.PodInformer
	services core.ServiceInformer
	replicas apps.ReplicaSetInformer
}

// Configure before starting the consumer or its refresh goroutine.
func (e *Enricher) UseInformers(f informers.SharedInformerFactory) {
	w := &resourceCache{f.Core().V1().Pods(), f.Core().V1().Services(), f.Apps().V1().ReplicaSets()}
	w.pods.Informer()
	w.services.Informer()
	w.replicas.Informer()
	e.watched = w
}
func (e *Enricher) listPods(ctx context.Context) (*corev1.PodList, error) {
	w := e.watched
	if w == nil || !w.pods.Informer().HasSynced() {
		return e.client.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	}
	items, err := w.pods.Lister().List(labels.Everything())
	out := &corev1.PodList{}
	for _, p := range items {
		out.Items = append(out.Items, *p)
	}
	return out, err
}
func (e *Enricher) listServices(ctx context.Context) (*corev1.ServiceList, error) {
	w := e.watched
	if w == nil || !w.services.Informer().HasSynced() {
		return e.client.CoreV1().Services("").List(ctx, metav1.ListOptions{})
	}
	items, err := w.services.Lister().List(labels.Everything())
	out := &corev1.ServiceList{}
	for _, s := range items {
		out.Items = append(out.Items, *s)
	}
	return out, err
}
func (e *Enricher) replicaSet(ctx context.Context, ns, name string) (*appsv1.ReplicaSet, error) {
	w := e.watched
	if w == nil || !w.replicas.Informer().HasSynced() {
		return e.client.AppsV1().ReplicaSets(ns).Get(ctx, name, metav1.GetOptions{})
	}
	return w.replicas.Lister().ReplicaSets(ns).Get(name)
}
