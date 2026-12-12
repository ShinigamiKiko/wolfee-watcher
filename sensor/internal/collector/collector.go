package collector

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/wolfee-watcher/pkg/env"
	admregv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

type CRDMeta struct {
	Name      string   `json:"name"`
	Group     string   `json:"group"`
	Kind      string   `json:"kind"`
	Plural    string   `json:"plural"`
	Scope     string   `json:"scope"`
	Versions  []string `json:"versions"`
	CreatedAt string   `json:"created_at"`
}

type Snapshot struct {
	CollectedAt time.Time `json:"collected_at"`

	Nodes               []corev1.Node                             `json:"nodes"`
	Pods                []corev1.Pod                              `json:"pods"`
	Deployments         []appsv1.Deployment                       `json:"deployments"`
	StatefulSets        []appsv1.StatefulSet                      `json:"stateful_sets"`
	DaemonSets          []appsv1.DaemonSet                        `json:"daemon_sets"`
	Namespaces          []corev1.Namespace                        `json:"namespaces"`
	ServiceAccounts     []corev1.ServiceAccount                   `json:"service_accounts"`
	ClusterRoles        []rbacv1.ClusterRole                      `json:"cluster_roles"`
	ClusterRoleBindings []rbacv1.ClusterRoleBinding               `json:"cluster_role_bindings"`
	Roles               []rbacv1.Role                             `json:"roles"`
	RoleBindings        []rbacv1.RoleBinding                      `json:"role_bindings"`
	NetworkPolicies     []netv1.NetworkPolicy                     `json:"network_policies"`
	Services            []corev1.Service                          `json:"services"`
	Secrets             []SecretMeta                              `json:"secrets"`
	CRDs                []CRDMeta                                 `json:"crds"`
	MutatingWebhooks    []admregv1.MutatingWebhookConfiguration   `json:"mutating_webhooks"`
	ValidatingWebhooks  []admregv1.ValidatingWebhookConfiguration `json:"validating_webhooks"`
}

type SecretMeta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Type      string            `json:"type"`
	Labels    map[string]string `json:"labels,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

const defaultPodListChunkSize = 500

func Collect(ctx context.Context, client kubernetes.Interface, cfg *rest.Config) (*Snapshot, error) {
	s := &Snapshot{CollectedAt: time.Now()}
	podChunkSize := int64(env.Int("SENSOR_POD_LIST_CHUNK_SIZE", defaultPodListChunkSize))

	if list, err := client.CoreV1().Nodes().List(ctx, metav1.ListOptions{}); err == nil {
		for i := range list.Items {
			stripMeta(&list.Items[i].ObjectMeta)
		}
		s.Nodes = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if pods, err := listPodsChunked(ctx, client, podChunkSize); err == nil {
		s.Pods = pods
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
		return nil, fmt.Errorf("collect pods: %w", err)
	}

	if list, err := client.AppsV1().Deployments("").List(ctx, metav1.ListOptions{}); err == nil {
		for i := range list.Items {
			stripMeta(&list.Items[i].ObjectMeta)
		}
		s.Deployments = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.AppsV1().StatefulSets("").List(ctx, metav1.ListOptions{}); err == nil {
		for i := range list.Items {
			stripMeta(&list.Items[i].ObjectMeta)
		}
		s.StatefulSets = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.AppsV1().DaemonSets("").List(ctx, metav1.ListOptions{}); err == nil {
		for i := range list.Items {
			stripMeta(&list.Items[i].ObjectMeta)
		}
		s.DaemonSets = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{}); err == nil {
		s.Namespaces = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.CoreV1().ServiceAccounts("").List(ctx, metav1.ListOptions{}); err == nil {
		s.ServiceAccounts = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{}); err == nil {
		s.ClusterRoles = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{}); err == nil {
		s.ClusterRoleBindings = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.RbacV1().Roles("").List(ctx, metav1.ListOptions{}); err == nil {
		s.Roles = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.RbacV1().RoleBindings("").List(ctx, metav1.ListOptions{}); err == nil {
		s.RoleBindings = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{}); err == nil {
		s.NetworkPolicies = list.Items
		// nil means LIST failed; [] means LIST succeeded and found no policies.
		if s.NetworkPolicies == nil {
			s.NetworkPolicies = []netv1.NetworkPolicy{}
		}
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.CoreV1().Services("").List(ctx, metav1.ListOptions{}); err == nil {
		for i := range list.Items {
			stripMeta(&list.Items[i].ObjectMeta)
		}
		s.Services = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.CoreV1().Secrets("").List(ctx, metav1.ListOptions{}); err == nil {
		for _, sec := range list.Items {
			s.Secrets = append(s.Secrets, SecretMeta{
				Name:      sec.Name,
				Namespace: sec.Namespace,
				Type:      string(sec.Type),
				Labels:    sec.Labels,
				CreatedAt: sec.CreationTimestamp.Time,
			})
		}
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.AdmissionregistrationV1().MutatingWebhookConfigurations().List(ctx, metav1.ListOptions{}); err == nil {
		s.MutatingWebhooks = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if list, err := client.AdmissionregistrationV1().ValidatingWebhookConfigurations().List(ctx, metav1.ListOptions{}); err == nil {
		s.ValidatingWebhooks = list.Items
	} else {
		slog.Error("list_failed", "component", "sensor/collector", "error", err)
	}

	if cfg != nil {
		dynClient, dynErr := dynamic.NewForConfig(cfg)
		if dynErr != nil {
			slog.Error("crd_client_failed", "component", "sensor/collector", "error", dynErr)
		} else {
			crdGVR := schema.GroupVersionResource{
				Group:    "apiextensions.k8s.io",
				Version:  "v1",
				Resource: "customresourcedefinitions",
			}
			list, listErr := dynClient.Resource(crdGVR).List(ctx, metav1.ListOptions{})
			if listErr != nil {
				slog.Error("crd_list_failed", "component", "sensor/collector", "error", listErr)
			} else {
				slog.Debug("crds_listed", "component", "sensor/collector", "crds", len(list.Items))
				for _, item := range list.Items {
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
		}
	}

	slog.Info("snapshot_collected", "component", "sensor/collector", "nodes", len(s.Nodes), "pods", len(s.Pods), "deployments", len(s.Deployments), "statefulsets", len(s.StatefulSets), "daemonsets", len(s.DaemonSets), "crds", len(s.CRDs))

	return s, nil
}

func RunLoop(ctx context.Context, client kubernetes.Interface, cfg *rest.Config, interval time.Duration, store func(*Snapshot)) {
	if runInformers(ctx, client, cfg, interval, store) || ctx.Err() != nil {
		return
	}
	// Installations with partial resource permissions retain the periodic collector.

	timeoutSec := env.Int("SENSOR_COLLECT_TIMEOUT_SEC", 45)
	snap, err := collectWithTimeout(ctx, client, cfg, time.Duration(timeoutSec)*time.Second)
	if err == nil {
		store(snap)
	} else {
		slog.Error("collect_failed", "component", "sensor/collector", "error", err)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if snap, err := collectWithTimeout(ctx, client, cfg, time.Duration(timeoutSec)*time.Second); err == nil {
				store(snap)
			} else {
				slog.Error("collect_failed", "component", "sensor/collector", "error", err)
			}
		}
	}
}

func collectWithTimeout(ctx context.Context, client kubernetes.Interface, cfg *rest.Config, timeout time.Duration) (*Snapshot, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return Collect(cctx, client, cfg)
}

func getString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func listPodsChunked(ctx context.Context, client kubernetes.Interface, chunkSize int64) ([]corev1.Pod, error) {
	out := make([]corev1.Pod, 0, 1024)
	continueToken := ""

	for {
		list, err := client.CoreV1().Pods("").List(ctx, metav1.ListOptions{
			Limit:    chunkSize,
			Continue: continueToken,
		})
		if err != nil {
			return nil, err
		}

		for i := range list.Items {
			stripMeta(&list.Items[i].ObjectMeta)
			stripPodNoise(&list.Items[i])
		}
		out = append(out, list.Items...)

		if list.Continue == "" {
			break
		}
		continueToken = list.Continue
	}

	slog.Debug("pods_listed", "component", "sensor/collector", "pods", len(out), "chunk_size", chunkSize)
	return out, nil
}

func stripMeta(m *metav1.ObjectMeta) {
	m.ManagedFields = nil
	if m.Annotations != nil {
		delete(m.Annotations, "kubectl.kubernetes.io/last-applied-configuration")
		if len(m.Annotations) == 0 {
			m.Annotations = nil
		}
	}
}

func stripPodNoise(p *corev1.Pod) {
	p.Status.Conditions = nil
	p.Status.ContainerStatuses = nil
	p.Status.InitContainerStatuses = nil
	p.Status.EphemeralContainerStatuses = nil
}
