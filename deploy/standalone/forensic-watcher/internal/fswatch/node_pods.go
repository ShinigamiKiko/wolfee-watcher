package fswatch

import (
	"context"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	coreinformers "k8s.io/client-go/informers/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

func newNodePodCache(client kubernetes.Interface, node string) cache.SharedIndexInformer {
	if client == nil || node == "" {
		return nil
	}
	return coreinformers.NewFilteredPodInformer(client, metav1.NamespaceAll, 0, cache.Indexers{}, func(o *metav1.ListOptions) {
		o.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", node).String()
	})
}
func (w *Watcher) getPod(ctx context.Context, ns, name string) (*corev1.Pod, error) {
	if w.nodePods != nil && w.nodePods.HasSynced() {
		obj, found, err := w.nodePods.GetStore().GetByKey(ns + "/" + name)
		if err != nil {
			return nil, err
		}
		if found {
			return obj.(*corev1.Pod), nil
		}
	}
	return w.client.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
}
