package checker

import (
	"context"
	"fmt"
	netinformers "k8s.io/client-go/informers/networking/v1"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
)

type Result int

const (
	Allowed Result = iota
	Blocked
	Unknown
)

func (r Result) String() string {
	if r == Blocked {
		return "blocked"
	}
	if r == Unknown {
		return "unknown"
	}
	return "allowed"
}

type nsPolicies struct {
	policies  []networkingv1.NetworkPolicy
	refreshed time.Time
}

// Keep only the destination metadata used in NetworkPolicy evaluation.
type policyPod struct {
	namespace string
	labels    labels.Set
	ports     []corev1.ContainerPort
}

type Checker struct {
	watched      netinformers.NetworkPolicyInformer
	client       kubernetes.Interface
	mu           sync.RWMutex
	byNS         map[string]nsPolicies
	ttl          time.Duration
	podsMu       sync.Mutex
	namespacesMu sync.Mutex
	namespacesAt time.Time
	namespaces   map[string]labels.Set
	podsAt       time.Time
	pods         map[netip.Addr]*policyPod
}

func New(client kubernetes.Interface) *Checker {
	return &Checker{client: client, byNS: make(map[string]nsPolicies), ttl: 30 * time.Second}
}

type Destination struct {
	IP       string
	Port     int
	Protocol corev1.Protocol
	Service  bool
}

func (c *Checker) Check(ctx context.Context, srcNS string, podLabels map[string]string, dst Destination) (Result, error) {
	policies, err := c.getPolicies(ctx, srcNS)
	if err != nil {
		return Unknown, err
	}
	ip, err := netip.ParseAddr(dst.IP)
	if err != nil {
		return Unknown, err
	}
	getPod := sync.OnceValues(func() (*policyPod, error) {
		if dst.Service {
			return nil, fmt.Errorf("service backend for %s is unknown", dst.IP)
		}
		return c.destinationPod(ctx, ip)
	})
	getNamespace := sync.OnceValues(func() (labels.Set, error) {
		pod, err := getPod()
		if err != nil || pod == nil {
			return nil, err
		}
		return c.namespaceLabels(ctx, pod.namespace)
	})
	isolated := false
	var lookupErr error
	for _, p := range policies {
		explicitEgress := slices.Contains(p.Spec.PolicyTypes, networkingv1.PolicyTypeEgress)
		defaultEgress := len(p.Spec.PolicyTypes) == 0 && len(p.Spec.Egress) > 0
		if !explicitEgress && !defaultEgress {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&p.Spec.PodSelector)
		if err != nil {
			return Unknown, err
		}
		if !sel.Matches(labels.Set(podLabels)) {
			continue
		}
		isolated = true
		for _, rule := range p.Spec.Egress {
			ports, portErr := matchesPort(rule.Ports, dst, getPod)
			if !ports && portErr == nil {
				continue
			}
			peers, peerErr := matchesPeer(rule.To, srcNS, ip, getPod, getNamespace)
			if !peers && peerErr == nil {
				continue
			}
			if portErr != nil {
				lookupErr = portErr
				continue
			}
			if peerErr != nil {
				lookupErr = peerErr
				continue
			}
			return Allowed, nil
		}
	}
	if lookupErr != nil {
		return Unknown, lookupErr
	}
	if isolated {
		return Blocked, nil
	}
	return Allowed, nil
}

func matchesPort(ports []networkingv1.NetworkPolicyPort, dst Destination, getPod func() (*policyPod, error)) (bool, error) {
	var lookupErr error
	for _, p := range ports {
		protocol := corev1.ProtocolTCP
		if p.Protocol != nil {
			protocol = *p.Protocol
		}
		if protocol != dst.Protocol {
			continue
		}
		if p.Port == nil {
			return true, nil
		}
		if p.Port.Type == intstr.Int {
			end := p.Port.IntVal
			if p.EndPort != nil {
				end = *p.EndPort
			}
			if dst.Port >= int(p.Port.IntVal) && dst.Port <= int(end) {
				return true, nil
			}
			continue
		}
		pod, err := getPod()
		if err != nil {
			lookupErr = err
			continue
		}
		if pod == nil {
			continue
		}
		for _, cp := range pod.ports {
			if cp.Name == p.Port.StrVal && int(cp.ContainerPort) == dst.Port && (cp.Protocol == protocol || cp.Protocol == "" && protocol == corev1.ProtocolTCP) {
				return true, nil
			}
		}
	}
	return len(ports) == 0, lookupErr
}

func matchesPeer(peers []networkingv1.NetworkPolicyPeer, srcNS string, ip netip.Addr, getPod func() (*policyPod, error), getNamespace func() (labels.Set, error)) (bool, error) {
	var lookupErr error
	for _, p := range peers {
		if p.IPBlock != nil {
			if inIPBlock(ip, *p.IPBlock) {
				return true, nil
			}
			continue
		}
		if p.PodSelector == nil && p.NamespaceSelector == nil {
			return true, nil
		}
		pod, err := getPod()
		if err != nil {
			lookupErr = err
			continue
		}
		if pod == nil || p.NamespaceSelector == nil && pod.namespace != srcNS {
			continue
		}
		if p.PodSelector != nil {
			sel, err := metav1.LabelSelectorAsSelector(p.PodSelector)
			if err != nil {
				lookupErr = err
				continue
			}
			if !sel.Matches(pod.labels) {
				continue
			}
		}
		if p.NamespaceSelector != nil {
			sel, err := metav1.LabelSelectorAsSelector(p.NamespaceSelector)
			if err != nil {
				lookupErr = err
				continue
			}
			if !sel.Empty() {
				ns, err := getNamespace()
				if err != nil {
					lookupErr = err
					continue
				}
				if !sel.Matches(ns) {
					continue
				}
			}
		}
		return true, nil
	}
	return len(peers) == 0, lookupErr
}

func inIPBlock(ip netip.Addr, block networkingv1.IPBlock) bool {
	cidr, err := netip.ParsePrefix(block.CIDR)
	if err != nil || !cidr.Contains(ip) {
		return false
	}
	for _, ex := range block.Except {
		prefix, err := netip.ParsePrefix(ex)
		if err != nil || prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func (c *Checker) destinationPod(ctx context.Context, ip netip.Addr) (*policyPod, error) {
	c.podsMu.Lock()
	defer c.podsMu.Unlock()
	if time.Since(c.podsAt) >= c.ttl {
		list, err := c.client.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		byIP := make(map[netip.Addr]*policyPod)
		for i := range list.Items {
			p := &list.Items[i]
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			identity := &policyPod{namespace: p.Namespace, labels: labels.Set(p.Labels)}
			for _, container := range p.Spec.Containers {
				identity.ports = append(identity.ports, container.Ports...)
			}
			index := func(addr string) {
				ip, err := netip.ParseAddr(addr)
				if err != nil {
					return
				}
				if prev, exists := byIP[ip]; p.Spec.HostNetwork || exists && prev != identity {
					byIP[ip] = nil
				} else {
					byIP[ip] = identity
				}
			}
			index(p.Status.PodIP)
			for _, addr := range p.Status.PodIPs {
				index(addr.IP)
			}
		}
		c.pods, c.podsAt = byIP, time.Now()
	}
	pod, found := c.pods[ip]
	if found && pod == nil {
		return nil, fmt.Errorf("destination %s has no unique pod identity", ip)
	}
	return pod, nil
}

func (c *Checker) namespaceLabels(ctx context.Context, name string) (labels.Set, error) {
	c.namespacesMu.Lock()
	defer c.namespacesMu.Unlock()
	if time.Since(c.namespacesAt) >= c.ttl {
		list, err := c.client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		byName := make(map[string]labels.Set, len(list.Items))
		for _, ns := range list.Items {
			byName[ns.Name] = labels.Set(ns.Labels)
		}
		c.namespaces, c.namespacesAt = byName, time.Now()
	}
	ns, ok := c.namespaces[name]
	if !ok {
		return nil, fmt.Errorf("unknown destination namespace %s", name)
	}
	return ns, nil
}

func (c *Checker) UseInformer(i netinformers.NetworkPolicyInformer) { i.Informer(); c.watched = i }
func (c *Checker) getPolicies(ctx context.Context, ns string) ([]networkingv1.NetworkPolicy, error) {
	if i := c.watched; i != nil && i.Informer().HasSynced() {
		policies, err := i.Lister().NetworkPolicies(ns).List(labels.Everything())
		if err != nil {
			return nil, err
		}
		out := make([]networkingv1.NetworkPolicy, 0, len(policies))
		for _, p := range policies {
			out = append(out, *p)
		}
		return out, nil
	}
	c.mu.RLock()
	if e, ok := c.byNS[ns]; ok && time.Since(e.refreshed) < c.ttl {
		p := e.policies
		c.mu.RUnlock()
		return p, nil
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()

	if e, ok := c.byNS[ns]; ok && time.Since(e.refreshed) < c.ttl {
		return e.policies, nil
	}

	list, err := c.client.NetworkingV1().NetworkPolicies(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		slog.Error("netpol_list_failed", "component", "anomaly-detector/checker", "ns", ns, "error", err)
		if e, ok := c.byNS[ns]; ok {
			return e.policies, nil
		}
		return nil, err
	}

	c.byNS[ns] = nsPolicies{policies: list.Items, refreshed: time.Now()}
	slog.Info("netpol_refreshed", "component", "anomaly-detector/checker", "count", len(list.Items), "ns", ns)
	return list.Items, nil
}
