package podterminal

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	authzv1 "k8s.io/api/authorization/v1"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes/scheme"
	authorization "k8s.io/client-go/kubernetes/typed/authorization/v1"
	core "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
	"k8s.io/client-go/transport/spdy"
)

const Path = "/v1/forensics/terminal"

type target struct {
	ns, pod, uid, container, id string
	cleanup                     bool
}

func parseTarget(q url.Values) (target, bool) {
	t := target{ns: q.Get("ns"), pod: q.Get("pod"), uid: q.Get("uid"), container: q.Get("container"), id: q.Get("containerId")}
	return t, len(validation.IsDNS1123Label(t.ns)) == 0 && len(validation.IsDNS1123Subdomain(t.pod)) == 0 && len(validation.IsDNS1123Label(t.container)) == 0 && t.uid != "" && len(t.uid) <= 128 && t.id != "" && len(t.id) <= 256
}
func (t target) matches(p *v1.Pod) bool {
	if string(p.UID) != t.uid || (p.DeletionTimestamp != nil && !t.cleanup) || p.Status.Phase != v1.PodRunning {
		return false
	}
	for _, c := range p.Status.ContainerStatuses {
		if c.Name == t.container && c.ContainerID == t.id && c.State.Running != nil {
			return true
		}
	}
	return false
}

type runner interface {
	pod(context.Context, target) (*v1.Pod, error)
	verify(context.Context, target) error
	exec(context.Context, target, []string, remotecommand.StreamOptions) error
}
type kubeRunner struct {
	cfg  *rest.Config
	core core.CoreV1Interface
}

func (k kubeRunner) pod(ctx context.Context, t target) (*v1.Pod, error) {
	return k.core.Pods(t.ns).Get(ctx, t.pod, metav1.GetOptions{})
}
func (k kubeRunner) verify(ctx context.Context, t target) error {
	p, err := k.pod(ctx, t)
	if err != nil {
		return err
	}
	if !t.matches(p) {
		return errors.New("container identity changed")
	}
	return nil
}
func (k kubeRunner) exec(ctx context.Context, t target, cmd []string, streams remotecommand.StreamOptions) error {
	if err := k.verify(ctx, t); err != nil {
		return err
	}
	req := k.core.RESTClient().Post().Namespace(t.ns).Resource("pods").Name(t.pod).SubResource("exec").
		VersionedParams(&v1.PodExecOptions{Container: t.container, Command: cmd, Stdin: streams.Stdin != nil, Stdout: streams.Stdout != nil, Stderr: streams.Stderr != nil, TTY: streams.Tty}, scheme.ParameterCodec)
	tr, up, err := spdy.RoundTripperFor(k.cfg)
	if err != nil {
		return err
	}
	ex, err := remotecommand.NewSPDYExecutorRejectRedirects(tr, up, http.MethodPost, req.URL())
	if err != nil {
		return err
	}
	return ex.StreamWithContext(ctx, streams)
}

// Kubernetes checks exec on upgrade. Revalidate the impersonated subject for
// long-lived sessions when operators change namespace RBAC after admission.
func (k kubeRunner) revalidate(ctx context.Context, t target) error {
	if err := k.verify(ctx, t); err != nil {
		return err
	}
	client, err := authorization.NewForConfig(k.cfg)
	if err != nil {
		return err
	}
	result, err := client.SelfSubjectAccessReviews().Create(ctx, &authzv1.SelfSubjectAccessReview{
		Spec: authzv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace: t.ns, Verb: "create", Resource: "pods", Subresource: "exec", Name: t.pod,
		}},
	}, metav1.CreateOptions{})
	if err != nil {
		return err
	}
	if !result.Status.Allowed {
		return errors.New("exec permission revoked")
	}
	return nil
}

type Service struct {
	grants  map[string][]string
	runner  func(string) (runner, error)
	mu      sync.Mutex
	active  map[string]int
	count   int
	drained chan struct{}
}

func InCluster() *Service {
	var grants map[string][]string
	raw := os.Getenv("KVISIOR_TERMINAL_GRANTS")
	if raw == "" {
		return nil
	}
	prefix := os.Getenv("KVISIOR_TERMINAL_IDENTITY_PREFIX")
	if prefix == "" || json.Unmarshal([]byte(raw), &grants) != nil || len(grants) == 0 {
		return nil
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		slog.Error("terminal_kubernetes_config_unavailable")
		return nil
	}
	return &Service{grants: grants, active: map[string]int{}, runner: func(user string) (runner, error) {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: prefix + user}
		client, err := core.NewForConfig(c)
		return kubeRunner{c, client}, err
	}}
}
func (s *Service) Allowed(user, namespace string) bool {
	return user != "" && len(validation.IsDNS1123Label(namespace)) == 0 && slices.Contains(s.grants[user], namespace)
}
func (s *Service) acquire(user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.drained != nil || s.count >= 12 || s.active[user] >= 2 {
		return false
	}
	s.count++
	s.active[user]++
	return true
}
func (s *Service) release(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.count--
	if s.count == 0 && s.drained != nil {
		close(s.drained)
	}
	s.active[user]--
	if s.active[user] == 0 {
		delete(s.active, user)
	}
}

// Wait for registered shells to be cleaned up on graceful exit. net/http
// Shutdown does not wait for hijacked WebSocket connections.
func (s *Service) Drain(ctx context.Context) error {
	s.mu.Lock()
	if s.drained == nil {
		s.drained = make(chan struct{})
		if s.count == 0 {
			close(s.drained)
		}
	}
	drained := s.drained
	s.mu.Unlock()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

const protocol = "wolfee.terminal.v1"

func BrowserOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 {
		return false
	}
	u, err := url.Parse(origins[0])
	return err == nil && u.Scheme == "https" && strings.EqualFold(u.Host, r.Host) && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func (s *Service) Open(w http.ResponseWriter, r *http.Request, user string, delegated bool) {
	t, ok := parseTarget(r.URL.Query())
	if !ok {
		http.Error(w, "invalid live container", http.StatusBadRequest)
		return
	}
	if !s.Allowed(user, t.ns) {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	if !websocket.IsWebSocketUpgrade(r) || !slices.Contains(websocket.Subprotocols(r), protocol) {
		http.Error(w, "terminal protocol required", http.StatusBadRequest)
		return
	}
	if !s.acquire(user) {
		http.Error(w, "terminal session limit reached", http.StatusTooManyRequests)
		return
	}
	defer s.release(user)
	backend, err := s.runner(user)
	if err != nil {
		http.Error(w, "Kubernetes unavailable", http.StatusServiceUnavailable)
		return
	}
	// The outer gateway validates the browser Origin before routing. A paired edge
	// receives an authenticated internal upgrade without an Origin header.
	up := websocket.Upgrader{Subprotocols: []string{protocol}, CheckOrigin: func(req *http.Request) bool {
		return BrowserOrigin(req) || (delegated && len(req.Header.Values("Origin")) == 0)
	}, HandshakeTimeout: 5 * time.Second}
	ws, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	if k, ok := backend.(kubeRunner); ok {
		go func() {
			tick := time.NewTicker(15 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					check, done := context.WithTimeout(ctx, 4*time.Second)
					err := k.revalidate(check, t)
					done()
					if err != nil {
						cancel()
						return
					}
				}
			}
		}()
	}
	ch := newChannel(ctx, ws, cancel)
	idle := time.AfterFunc(3*time.Minute, cancel)
	stop := context.AfterFunc(ctx, func() { _ = ws.Close() })
	defer stop()
	go ch.read(cancel, idle)
	defer slog.Info("pod_terminal_closed", "user", user, "namespace", t.ns, "pod", t.pod, "uid", t.uid, "container", t.container)
	if err := backend.verify(ctx, t); err != nil {
		ch.status("error", "Access denied or the container has changed.")
		return
	}
	shell := ""
	for _, candidate := range []string{"/bin/bash", "/bin/sh"} {
		probe, done := context.WithTimeout(ctx, 4*time.Second)
		err = backend.exec(probe, t, fixedCommand(candidate, ":"), remotecommand.StreamOptions{Stdout: io.Discard, Stderr: io.Discard})
		done()
		if ctx.Err() != nil {
			return
		}
		if err == nil && shell == "" {
			shell = candidate
		}
	}
	if shell == "" {
		ch.status("error", "Cannot start Bash or sh. Check shell availability and Kubernetes exec permissions.")
		return
	}
	slog.Info("pod_terminal_open", "user", user, "namespace", t.ns, "pod", t.pod, "uid", t.uid, "container", t.container, "shell", shell)
	err = runShell(ctx, backend, t, shell, remotecommand.StreamOptions{Tty: true, Stdin: ch, Stdout: ch, TerminalSizeQueue: ch}, func() bool { return ch.status("shell", shell) })
	if err != nil && ctx.Err() == nil {
		ch.status("error", "The container stream ended or Kubernetes denied the request.")
		return
	}
	ch.status("closed", "Shell exited.")
}
