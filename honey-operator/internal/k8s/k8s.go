package k8s

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
)

var SupportedServices = map[string]int32{
	"dns":      5353,
	"postgres": 5432,
	"redis":    6379,
	"elastic":  9200,
	"mysql":    3306,
	"ssh":      22,
	"ftp":      21,
	"http":     80,
	"https":    443,
	"smtp":     25,
	"imap":     143,
	"ldap":     389,
	"vnc":      5900,
	"rdp":      3389,
}

const (
	image          = "localhost/wolfee-watcher/honeypot:latest"
	labelComponent = "deception"
	labelManagedBy = "h-operator"
)

func honeypotImage() string {
	if value := os.Getenv("HONEYPOT_IMAGE"); value != "" {
		return value
	}
	return image
}

var blockedNamespaces = map[string]bool{
	"kube-system":     true,
	"kube-public":     true,
	"kube-node-lease": true,
}

var ErrNamespaceNotAllowed = errors.New("namespace is not allowed for honeypots")

type Manager struct {
	client            kubernetes.Interface
	lifecycle         sync.Mutex
	allowedNamespaces []string
	allowed           map[string]struct{}
}

func New(client kubernetes.Interface, namespaces ...string) *Manager {
	if len(namespaces) == 0 {
		if configured := strings.TrimSpace(os.Getenv("HONEYPOT_ALLOWED_NAMESPACES")); configured != "" {
			namespaces = strings.Split(configured, ",")
		} else {
			namespaces = []string{os.Getenv("POD_NAMESPACE")}
		}
	}
	m := &Manager{client: client, allowed: make(map[string]struct{})}
	for _, configured := range namespaces {
		for _, namespace := range strings.Split(configured, ",") {
			namespace = strings.TrimSpace(namespace)
			if namespace == "" {
				continue
			}
			if _, exists := m.allowed[namespace]; exists {
				continue
			}
			m.allowed[namespace] = struct{}{}
			m.allowedNamespaces = append(m.allowedNamespaces, namespace)
		}
	}
	return m
}

func (m *Manager) AllowedNamespaces() []string {
	return append([]string(nil), m.allowedNamespaces...)
}

func (m *Manager) DefaultNamespace() string {
	if len(m.allowedNamespaces) == 0 {
		return ""
	}
	return m.allowedNamespaces[0]
}

func (m *Manager) ValidateNamespace(namespace string) error {
	if _, ok := m.allowed[namespace]; !ok {
		return fmt.Errorf("%w: %q", ErrNamespaceNotAllowed, namespace)
	}
	return nil
}

func (m *Manager) CheckNamespace(_ context.Context, namespace string) error {
	return m.ValidateNamespace(namespace)
}

func (m *Manager) Create(ctx context.Context, name, ns string, services []string) error {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	return m.create(ctx, name, ns, services)
}

func (m *Manager) create(ctx context.Context, name, ns string, services []string) error {
	if err := m.ValidateNamespace(ns); err != nil {
		return err
	}
	if blockedNamespaces[ns] {
		return fmt.Errorf("namespace %q is protected and cannot be used for honeypots", ns)
	}
	podName := "h-" + name
	if len(services) == 0 {
		return fmt.Errorf("at least one service is required")
	}

	for _, svc := range services {
		if _, ok := SupportedServices[svc]; !ok {
			return fmt.Errorf("unsupported service: %s", svc)
		}
	}
	cmCreated := false
	if err := m.createConfigMap(ctx, podName, name, ns, services); err != nil {
		if k8serrors.IsAlreadyExists(err) {
			cm, getErr := m.client.CoreV1().ConfigMaps(ns).Get(ctx, podName+"-config", metav1.GetOptions{})
			if getErr != nil {
				return fmt.Errorf("existing configmap: %w", getErr)
			}
			config, configErr := buildConfig(services)
			if configErr != nil {
				return configErr
			}
			if !owned(cm, podName) || cm.Data["config.json"] != config {
				return fmt.Errorf("existing configmap %s/%s is unowned or differs from requested configuration", ns, podName+"-config")
			}
		} else {
			log.Printf("[k8s] createConfigMap error: %v", err)
			return fmt.Errorf("configmap: %w", err)
		}
	} else {
		cmCreated = true
	}
	log.Printf("[k8s] configmap created for %s/%s", ns, podName)
	policyCreated := false
	if err := m.createNetworkPolicy(ctx, podName, name, ns, services); err != nil {
		if k8serrors.IsAlreadyExists(err) {
			policy, getErr := m.client.NetworkingV1().NetworkPolicies(ns).Get(ctx, podName+"-isolation", metav1.GetOptions{})
			if getErr == nil && owned(policy, podName) {
				err = nil
			} else if getErr != nil {
				err = getErr
			} else {
				err = fmt.Errorf("existing network policy %s/%s is not owned", ns, podName+"-isolation")
			}
		}
		if err != nil {
			var rollback error
			if cmCreated {
				rollback = m.deleteOwnedConfigMap(ctx, podName, ns)
			}
			log.Printf("[k8s] createNetworkPolicy error: %v", err)
			return errors.Join(fmt.Errorf("network policy: %w", err), rollback)
		}
	} else {
		policyCreated = true
	}
	log.Printf("[k8s] network policy created for %s/%s", ns, podName)
	podCreated := false
	if err := m.createPod(ctx, podName, name, ns, services); err != nil {
		if k8serrors.IsAlreadyExists(err) {
			pod, getErr := m.client.CoreV1().Pods(ns).Get(ctx, podName, metav1.GetOptions{})
			if getErr == nil && owned(pod, podName) {
				err = nil
			} else if getErr != nil {
				err = getErr
			} else {
				err = fmt.Errorf("existing pod %s/%s is not owned", ns, podName)
			}
		}
		if err != nil {
			var rollbackPolicy, rollbackCM error
			if policyCreated {
				rollbackPolicy = m.deleteOwnedNetworkPolicy(ctx, podName, ns)
			}
			if cmCreated {
				rollbackCM = m.deleteOwnedConfigMap(ctx, podName, ns)
			}
			log.Printf("[k8s] createPod error: %v", err)
			return errors.Join(fmt.Errorf("pod: %w", err), rollbackPolicy, rollbackCM)
		}
	} else {
		podCreated = true
	}
	log.Printf("[k8s] pod created for %s/%s", ns, podName)
	if err := m.createService(ctx, podName, name, ns, services); err != nil {
		if k8serrors.IsAlreadyExists(err) {
			svc, getErr := m.client.CoreV1().Services(ns).Get(ctx, podName, metav1.GetOptions{})
			if getErr == nil && owned(svc, podName) {
				return nil
			}
			if getErr != nil {
				err = getErr
			} else {
				err = fmt.Errorf("existing service %s/%s is not owned", ns, podName)
			}
		}
		var rollbackPod, rollbackPolicy, rollbackCM error
		if podCreated {
			rollbackPod = m.deleteOwnedPod(ctx, podName, ns)
		}
		if policyCreated {
			rollbackPolicy = m.deleteOwnedNetworkPolicy(ctx, podName, ns)
		}
		if cmCreated {
			rollbackCM = m.deleteOwnedConfigMap(ctx, podName, ns)
		}
		log.Printf("[k8s] createService error: %v", err)
		return errors.Join(fmt.Errorf("service: %w", err), rollbackPod, rollbackPolicy, rollbackCM)
	}
	return nil
}

func (m *Manager) Delete(ctx context.Context, name, ns string) error {
	if err := m.ValidateNamespace(ns); err != nil {
		return err
	}
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	resName := "h-" + name
	var errs []error
	if err := m.deleteOwnedService(ctx, resName, ns); err != nil {
		errs = append(errs, err)
	}
	if err := m.deleteOwnedPod(ctx, resName, ns); err != nil {
		errs = append(errs, err)
	}
	if err := m.deleteOwnedNetworkPolicy(ctx, resName, ns); err != nil {
		errs = append(errs, err)
	}
	if err := m.deleteOwnedConfigMap(ctx, resName, ns); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return fmt.Errorf("delete errors: %v", errs)
	}
	return nil
}

// RunReconciler restores missing managed resources from their config maps.
func (m *Manager) RunReconciler(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := m.Reconcile(ctx); err != nil && ctx.Err() == nil {
			log.Printf("[k8s] reconcile: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Manager) Reconcile(ctx context.Context) error {
	var errs []error
	for _, namespace := range m.allowedNamespaces {
		if err := m.reconcileNamespace(ctx, namespace); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) reconcileNamespace(ctx context.Context, namespace string) error {
	list, err := m.client.CoreV1().ConfigMaps(namespace).List(ctx, metav1.ListOptions{LabelSelector: "component=" + labelComponent + ",managed-by=" + labelManagedBy})
	if err != nil {
		return err
	}
	var errs []error
	for _, item := range list.Items {
		m.lifecycle.Lock()
		cm, err := m.client.CoreV1().ConfigMaps(item.Namespace).Get(ctx, item.Name, metav1.GetOptions{})
		if k8serrors.IsNotFound(err) {
			m.lifecycle.Unlock()
			continue
		}
		if err != nil {
			m.lifecycle.Unlock()
			errs = append(errs, err)
			continue
		}
		name := cm.Labels["honeypot-name"]
		podName := "h-" + name
		if name == "" || cm.Name != podName+"-config" || !owned(cm, podName) {
			m.lifecycle.Unlock()
			continue
		}
		var cfg struct {
			Honeypots map[string]json.RawMessage `json:"honeypots"`
		}
		if err = json.Unmarshal([]byte(cm.Data["config.json"]), &cfg); err != nil {
			m.lifecycle.Unlock()
			errs = append(errs, fmt.Errorf("invalid honeypot config %s/%s: %w", cm.Namespace, cm.Name, err))
			continue
		}
		services := make([]string, 0, len(cfg.Honeypots))
		for name := range cfg.Honeypots {
			services = append(services, name)
		}
		sort.Strings(services)
		if err = m.create(ctx, name, cm.Namespace, services); err != nil {
			errs = append(errs, fmt.Errorf("reconcile %s/%s: %w", cm.Namespace, name, err))
		}
		m.lifecycle.Unlock()
	}
	return errors.Join(errs...)
}

func owned(meta metav1.Object, name string) bool {
	l := meta.GetLabels()
	return l["managed-by"] == labelManagedBy && l["component"] == labelComponent && l["app"] == name
}

func (m *Manager) deleteOwnedService(ctx context.Context, name, ns string) error {
	obj, err := m.client.CoreV1().Services(ns).Get(ctx, name, metav1.GetOptions{})
	if k8serrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !owned(obj, name) {
		return fmt.Errorf("refusing to delete unowned service %s/%s", ns, name)
	}
	uid := obj.UID
	err = m.client.CoreV1().Services(ns).Delete(ctx, name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
	if k8serrors.IsNotFound(err) {
		return nil
	}
	return err
}

func (m *Manager) deleteOwnedPod(ctx context.Context, name, ns string) error {
	obj, err := m.client.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
	if k8serrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !owned(obj, name) {
		return fmt.Errorf("refusing to delete unowned pod %s/%s", ns, name)
	}
	uid := obj.UID
	err = m.client.CoreV1().Pods(ns).Delete(ctx, name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
	if k8serrors.IsNotFound(err) {
		return nil
	}
	return err
}

func (m *Manager) deleteOwnedNetworkPolicy(ctx context.Context, name, ns string) error {
	obj, err := m.client.NetworkingV1().NetworkPolicies(ns).Get(ctx, name+"-isolation", metav1.GetOptions{})
	if k8serrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !owned(obj, name) {
		return fmt.Errorf("refusing to delete unowned network policy %s/%s", ns, name+"-isolation")
	}
	uid := obj.UID
	err = m.client.NetworkingV1().NetworkPolicies(ns).Delete(ctx, name+"-isolation", metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
	if k8serrors.IsNotFound(err) {
		return nil
	}
	return err
}

func (m *Manager) deleteOwnedConfigMap(ctx context.Context, name, ns string) error {
	obj, err := m.client.CoreV1().ConfigMaps(ns).Get(ctx, name+"-config", metav1.GetOptions{})
	if k8serrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !owned(obj, name) {
		return fmt.Errorf("refusing to delete unowned configmap %s/%s", ns, name+"-config")
	}
	uid := obj.UID
	err = m.client.CoreV1().ConfigMaps(ns).Delete(ctx, name+"-config", metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
	if k8serrors.IsNotFound(err) {
		return nil
	}
	return err
}

func (m *Manager) List(ctx context.Context, ns string) ([]corev1.Pod, error) {
	if ns != "" {
		if err := m.ValidateNamespace(ns); err != nil {
			return nil, err
		}
		list, err := m.client.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{
			LabelSelector: "component=" + labelComponent + ",managed-by=" + labelManagedBy,
		})
		if err != nil {
			return nil, err
		}
		return list.Items, nil
	}

	var pods []corev1.Pod
	for _, namespace := range m.allowedNamespaces {
		items, err := m.List(ctx, namespace)
		if err != nil {
			return nil, err
		}
		pods = append(pods, items...)
	}
	return pods, nil
}

func (m *Manager) GetService(ctx context.Context, name, ns string) (*corev1.Service, error) {
	if err := m.ValidateNamespace(ns); err != nil {
		return nil, err
	}
	return m.client.CoreV1().Services(ns).Get(ctx, "h-"+name, metav1.GetOptions{})
}

func (m *Manager) Logs(ctx context.Context, name, ns string, tailLines int64) ([]byte, error) {
	if err := m.ValidateNamespace(ns); err != nil {
		return nil, err
	}
	opts := &corev1.PodLogOptions{}
	if tailLines > 0 {
		opts.TailLines = &tailLines
	}
	req := m.client.CoreV1().Pods(ns).GetLogs("h-"+name, opts)
	stream, err := req.Stream(ctx)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	const maxLogBytes = 16 << 20
	buf, err := io.ReadAll(io.LimitReader(stream, maxLogBytes+1))
	if len(buf) > maxLogBytes {
		return buf[:maxLogBytes], fmt.Errorf("pod logs exceed %d bytes", maxLogBytes)
	}
	return buf, err
}

// StreamLogs processes each complete record without buffering the whole pod log.
func (m *Manager) StreamLogs(ctx context.Context, name, ns string, consume func([]byte) error) error {
	if err := m.ValidateNamespace(ns); err != nil {
		return err
	}
	stream, err := m.client.CoreV1().Pods(ns).GetLogs("h-"+name, &corev1.PodLogOptions{}).Stream(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()

	const maxLineBytes = 16 << 20
	r := bufio.NewReaderSize(stream, 64*1024)
	var line []byte
	overflow := false
	var result error
	for {
		part, readErr := r.ReadSlice('\n')
		if !overflow {
			if len(line)+len(part) > maxLineBytes {
				overflow = true
				line = nil
				result = fmt.Errorf("honeypot log record exceeds %d bytes", maxLineBytes)
			} else {
				line = append(line, part...)
			}
		}
		if readErr == bufio.ErrBufferFull {
			continue
		}
		if !overflow && len(line) > 0 {
			if err := consume(line); err != nil {
				if readErr != nil && readErr != io.EOF {
					return errors.Join(err, readErr)
				}
				return err
			}
		}
		line = nil
		overflow = false
		if readErr == io.EOF {
			return result
		}
		if readErr != nil {
			return errors.Join(result, readErr)
		}
	}
}

func labels(podName, userNname string) map[string]string {
	return labelsForPod(podName, userNname)
}

func labelsForPod(podName, userNname string) map[string]string {
	return map[string]string{
		"app":           podName,
		"component":     labelComponent,
		"managed-by":    labelManagedBy,
		"honeypot-name": userNname,
	}
}

func buildConfig(services []string) (string, error) {
	type svcCfg struct {
		Port    int32    `json:"port"`
		IP      string   `json:"ip"`
		Options []string `json:"options"`
	}
	honeypots := make(map[string]svcCfg, len(services))
	for _, svc := range services {
		port := SupportedServices[svc]
		honeypots[svc] = svcCfg{Port: port, IP: "0.0.0.0", Options: []string{"capture_commands"}}
	}
	cfg := map[string]interface{}{
		"logs":              "file,terminal,json",
		"logs_location":     "/var/log/honeypots/",
		"syslog_address":    "",
		"syslog_facility":   0,
		"postgres":          "",
		"sqlite_file":       "",
		"db_options":        []string{},
		"sniffer_filter":    "",
		"sniffer_interface": "",
		"honeypots":         honeypots,
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	return string(b), err
}

func (m *Manager) createConfigMap(ctx context.Context, podName, userName, ns string, services []string) error {
	cfgJSON, err := buildConfig(services)
	if err != nil {
		return err
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName + "-config",
			Namespace: ns,
			Labels:    labels(podName, userName),
		},
		Data: map[string]string{
			"config.json": cfgJSON,
		},
	}
	_, err = m.client.CoreV1().ConfigMaps(ns).Create(ctx, cm, metav1.CreateOptions{})
	return err
}

func (m *Manager) createNetworkPolicy(ctx context.Context, podName, userName, ns string, services []string) error {
	ports := make([]networkingv1.NetworkPolicyPort, 0, len(services))
	for _, service := range services {
		protocol := corev1.ProtocolTCP
		if service == "dns" {
			protocol = corev1.ProtocolUDP
		}
		port := intstr.FromInt(int(SupportedServices[service]))
		ports = append(ports, networkingv1.NetworkPolicyPort{Protocol: &protocol, Port: &port})
	}
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName + "-isolation",
			Namespace: ns,
			Labels:    labels(podName, userName),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector:  metav1.LabelSelector{MatchLabels: labels(podName, userName)},
			PolicyTypes:  []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
			Ingress:      []networkingv1.NetworkPolicyIngressRule{{Ports: ports}},
			Egress:       []networkingv1.NetworkPolicyEgressRule{},
		},
	}
	_, err := m.client.NetworkingV1().NetworkPolicies(ns).Create(ctx, policy, metav1.CreateOptions{})
	return err
}

func (m *Manager) createPod(ctx context.Context, podName, userName, ns string, services []string) error {
	svcList := ""
	for i, s := range services {
		if i > 0 {
			svcList += ","
		}
		svcList += s
	}

	var ports []corev1.ContainerPort
	for _, svc := range services {
		port := SupportedServices[svc]
		proto := corev1.ProtocolTCP
		if svc == "dns" {
			proto = corev1.ProtocolUDP
		}
		ports = append(ports, corev1.ContainerPort{
			Name:          svc,
			ContainerPort: port,
			Protocol:      proto,
		})
	}

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName,
			Namespace: ns,
			Labels:    labels(podName, userName),
		},
		Spec: corev1.PodSpec{
			RestartPolicy:                corev1.RestartPolicyAlways,
			AutomountServiceAccountToken: boolPtr(false),

			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot: boolPtr(true),
				RunAsUser:    int64Ptr(65534),
				RunAsGroup:   int64Ptr(65534),
				SeccompProfile: &corev1.SeccompProfile{
					Type: corev1.SeccompProfileTypeRuntimeDefault,
				},
			},
			Containers: []corev1.Container{
				{
					Name:            "honeypot",
					Image:           honeypotImage(),
					ImagePullPolicy: corev1.PullNever,
					Args: []string{
						"--setup", svcList,
						"--config", "/etc/honeypot/config.json",
						"--termination-strategy", "signal",
					},
					Ports: ports,
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("50m"),
							corev1.ResourceMemory: resource.MustParse("64Mi"),
						},
						Limits: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("500m"),
							corev1.ResourceMemory: resource.MustParse("256Mi"),
						},
					},
					LivenessProbe: &corev1.Probe{
						ProbeHandler: corev1.ProbeHandler{
							TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromString(services[0])},
						},
						InitialDelaySeconds: 5,
						PeriodSeconds:       10,
						TimeoutSeconds:      2,
						FailureThreshold:    3,
					},
					ReadinessProbe: &corev1.Probe{
						ProbeHandler: corev1.ProbeHandler{
							TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromString(services[0])},
						},
						InitialDelaySeconds: 2,
						PeriodSeconds:       5,
						TimeoutSeconds:      2,
						FailureThreshold:    3,
					},

					SecurityContext: &corev1.SecurityContext{
						AllowPrivilegeEscalation: boolPtr(false),
						RunAsNonRoot:             boolPtr(true),
						RunAsUser:                int64Ptr(65534),
						ReadOnlyRootFilesystem:   boolPtr(true),
						Capabilities: &corev1.Capabilities{
							Drop: []corev1.Capability{"ALL"},
							Add:  []corev1.Capability{"NET_BIND_SERVICE"},
						},
					},
					VolumeMounts: []corev1.VolumeMount{
						{Name: "config", MountPath: "/etc/honeypot", ReadOnly: true},
						{Name: "logs", MountPath: "/var/log/honeypots"},

						{Name: "tmp", MountPath: "/tmp"},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name: "config",
					VolumeSource: corev1.VolumeSource{
						ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: podName + "-config"},
						},
					},
				},
				{
					Name:         "logs",
					VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
				},
				{
					Name:         "tmp",
					VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
				},
			},
		},
	}
	_, err := m.client.CoreV1().Pods(ns).Create(ctx, pod, metav1.CreateOptions{})
	return err
}

func (m *Manager) createService(ctx context.Context, podName, userName, ns string, services []string) error {
	var ports []corev1.ServicePort
	for _, svc := range services {
		port := SupportedServices[svc]
		proto := corev1.ProtocolTCP
		if svc == "dns" {
			proto = corev1.ProtocolUDP
		}
		ports = append(ports, corev1.ServicePort{
			Name:       svc,
			Port:       port,
			TargetPort: intstr.FromInt(int(port)),
			Protocol:   proto,
		})
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName,
			Namespace: ns,
			Labels:    labels(podName, userName),
		},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": podName},
			Type:     corev1.ServiceTypeClusterIP,
			Ports:    ports,
		},
	}
	_, err := m.client.CoreV1().Services(ns).Create(ctx, svc, metav1.CreateOptions{})
	return err
}

func (m *Manager) deleteConfigMap(ctx context.Context, name, ns string) error {
	return m.client.CoreV1().ConfigMaps(ns).Delete(ctx, name+"-config", metav1.DeleteOptions{})
}
func (m *Manager) deletePod(ctx context.Context, name, ns string) error {
	return m.client.CoreV1().Pods(ns).Delete(ctx, name, metav1.DeleteOptions{})
}
func (m *Manager) deleteService(ctx context.Context, name, ns string) error {
	return m.client.CoreV1().Services(ns).Delete(ctx, name, metav1.DeleteOptions{})
}

func boolPtr(b bool) *bool    { return &b }
func int64Ptr(i int64) *int64 { return &i }
