package k8s

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
)

func TestManagerLogsReturnsPartialReadError(t *testing.T) {
	manager := newLogsTestManager(t, regressionRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := io.MultiReader(
			strings.NewReader("partial log line\n"),
			iotest.ErrReader(io.ErrUnexpectedEOF),
		)
		return regressionLogsResponse(req, body), nil
	}))

	raw, err := manager.Logs(context.Background(), "demo", "test", 0)
	if string(raw) != "partial log line\n" {
		t.Errorf("Logs returned partial data %q, want %q", raw, "partial log line\n")
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Logs error = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestManagerLogsBoundsBufferedResponse(t *testing.T) {
	const maxLogBytes = 16 << 20
	var requestedByteLimit string
	manager := newLogsTestManager(t, regressionRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		requestedByteLimit = req.URL.Query().Get("limitBytes")
		body := bytes.NewReader(bytes.Repeat([]byte("x"), maxLogBytes+1))
		return regressionLogsResponse(req, body), nil
	}))

	raw, err := manager.Logs(context.Background(), "demo", "test", 0)
	if err == nil {
		t.Fatal("Logs returned a nil error for a response over 16 MiB")
	}
	if len(raw) != maxLogBytes {
		t.Fatalf("Logs buffered %d bytes, want the 16 MiB budget", len(raw))
	}
	if requestedByteLimit != "" {
		t.Fatalf("Logs requested limitBytes=%q without continuation support", requestedByteLimit)
	}
}

func TestStreamLogsProcessesMoreThanBufferLimit(t *testing.T) {
	line := strings.Repeat("x", 1024) + "\n"
	const count = 17000
	manager := newLogsTestManager(t, regressionRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return regressionLogsResponse(req, strings.NewReader(strings.Repeat(line, count))), nil
	}))
	got := 0
	if err := manager.StreamLogs(context.Background(), "demo", "test", func(b []byte) error { got++; return nil }); err != nil {
		t.Fatal(err)
	}
	if got != count {
		t.Fatalf("got %d lines, want %d", got, count)
	}
}

func TestManagerStreamLogsContinuesAfterOversizedLine(t *testing.T) {
	valid := "valid event after overflow\n"
	raw := make([]byte, 0, 16<<20+len(valid)+2)
	raw = append(raw, bytes.Repeat([]byte("x"), 16<<20+1)...)
	raw = append(raw, '\n')
	raw = append(raw, valid...)
	manager := newLogsTestManager(t, regressionRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return regressionLogsResponse(req, bytes.NewReader(raw)), nil
	}))

	var lines []string
	err := manager.StreamLogs(context.Background(), "demo", "test", func(line []byte) error {
		lines = append(lines, string(line))
		return nil
	})
	if err == nil {
		t.Error("StreamLogs did not report the oversized line")
	}
	if len(lines) != 1 || lines[0] != valid {
		t.Fatalf("StreamLogs returned lines %q, want the valid line after the oversized record", lines)
	}
}

func TestManagerLogsCanLimitReadWithTailLines(t *testing.T) {
	const tailLines = int64(37)
	var requestedTail string
	manager := newLogsTestManager(t, regressionRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		requestedTail = req.URL.Query().Get("tailLines")
		return regressionLogsResponse(req, strings.NewReader("one line\n")), nil
	}))

	raw, err := manager.Logs(context.Background(), "demo", "test", tailLines)
	if err != nil {
		t.Fatalf("Logs returned an unexpected error: %v", err)
	}
	if requestedTail != "37" {
		t.Fatalf("tailLines query = %q, want %q", requestedTail, "37")
	}
	if string(raw) != "one line\n" {
		t.Fatalf("Logs returned %q, want %q", raw, "one line\n")
	}
}

func TestManagerCreateTreatsAlreadyExistsAsSuccess(t *testing.T) {
	config, err := buildConfig([]string{"ssh"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		objects []runtime.Object
	}{
		{
			name: "configmap",
			objects: []runtime.Object{&corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "h-demo-config", Namespace: "test", Labels: labels("h-demo", "demo")}, Data: map[string]string{"config.json": config},
			}},
		},
		{
			name: "pod",
			objects: []runtime.Object{&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "h-demo", Namespace: "test", Labels: labels("h-demo", "demo")},
			}},
		},
		{
			name: "service",
			objects: []runtime.Object{&corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: "h-demo", Namespace: "test", Labels: labels("h-demo", "demo")},
			}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manager := New(fake.NewSimpleClientset(test.objects...), "test")
			if err := manager.Create(context.Background(), "demo", "test", []string{"ssh"}); err != nil {
				t.Fatalf("Create rejected an already existing %s: %v", test.name, err)
			}
		})
	}
}

func TestManagerCreateRefusesUnownedExistingResource(t *testing.T) {
	client := fake.NewSimpleClientset(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "h-demo-config", Namespace: "test"}})
	if err := New(client, "test").Create(context.Background(), "demo", "test", []string{"ssh"}); err == nil {
		t.Fatal("must not adopt unowned configmap")
	}
	if _, err := client.CoreV1().ConfigMaps("test").Get(context.Background(), "h-demo-config", metav1.GetOptions{}); err != nil {
		t.Fatal("unowned resource changed")
	}
}

func TestManagerLeavesNetworkPoliciesToAdministrator(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "test")
	t.Setenv("HONEYPOT_ALLOWED_NAMESPACES", "")
	client := fake.NewSimpleClientset()
	m := New(client, "test")
	if err := m.Create(context.Background(), "demo", "test", []string{"ssh"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete(context.Background(), "demo", "test"); err != nil {
		t.Fatal(err)
	}
	created, deleted := false, false
	for _, action := range client.Actions() {
		if action.GetResource().Resource == "networkpolicies" && action.GetVerb() == "create" {
			created = true
		}
		if action.GetResource().Resource == "networkpolicies" && action.GetVerb() == "delete" {
			deleted = true
		}
	}
	if created || deleted {
		t.Fatalf("NetworkPolicy lifecycle actions: created=%v deleted=%v", created, deleted)
	}
}

func TestReconcileRestoresMissingManagedPod(t *testing.T) {
	client := fake.NewSimpleClientset()
	m := New(client, "test")
	if err := m.Create(context.Background(), "demo", "test", []string{"ssh"}); err != nil {
		t.Fatal(err)
	}
	if err := client.CoreV1().Pods("test").Delete(context.Background(), "h-demo", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CoreV1().Pods("test").Get(context.Background(), "h-demo", metav1.GetOptions{}); err != nil {
		t.Fatalf("pod not restored: %v", err)
	}
}

func TestManagerCreateReportsRollbackErrors(t *testing.T) {
	client := fake.NewSimpleClientset()
	client.PrependReactor("create", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("pod create failed")
	})
	client.PrependReactor("delete", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("configmap rollback failed")
	})

	err := New(client, "test").Create(context.Background(), "demo", "test", []string{"ssh"})
	if err == nil || !strings.Contains(err.Error(), "pod create failed") || !strings.Contains(err.Error(), "configmap rollback failed") {
		t.Fatalf("Create error = %v, want both the create failure and rollback failure", err)
	}
}

func TestManagerCreateRollbackRetainsPreexistingResources(t *testing.T) {
	config, err := buildConfig([]string{"ssh"})
	if err != nil {
		t.Fatal(err)
	}
	client := fake.NewSimpleClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "h-demo-config", Namespace: "test", Labels: labels("h-demo", "demo")}, Data: map[string]string{"config.json": config},
	})
	podAttempted := false
	client.PrependReactor("create", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		podAttempted = true
		return true, nil, errors.New("pod create failed")
	})

	if err := New(client, "test").Create(context.Background(), "demo", "test", []string{"ssh"}); err == nil {
		t.Fatal("Create returned nil after the pod create failure")
	}
	if !podAttempted {
		t.Fatal("Create did not continue after the preexisting configmap")
	}
	if _, err := client.CoreV1().ConfigMaps("test").Get(context.Background(), "h-demo-config", metav1.GetOptions{}); err != nil {
		t.Fatalf("rollback removed the preexisting configmap: %v", err)
	}
}

func TestManagerCreateRequiresService(t *testing.T) {
	manager := New(fake.NewSimpleClientset(), "test")
	if err := manager.Create(context.Background(), "demo", "test", nil); err == nil {
		t.Fatal("Create accepted a honeypot without a service for its probes")
	}
}

func TestManagerDeleteTreatsNotFoundAsSuccess(t *testing.T) {
	manager := New(fake.NewSimpleClientset(), "test")
	if err := manager.Delete(context.Background(), "missing", "test"); err != nil {
		t.Fatalf("Delete rejected already absent resources: %v", err)
	}
}

func TestManagerDeleteDoesNotRemoveUnownedResources(t *testing.T) {
	client := fake.NewSimpleClientset(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "h-demo", Namespace: "test"}})
	err := New(client, "test").Delete(context.Background(), "demo", "test")
	if err == nil {
		t.Fatal("expected refusal to delete an unowned pod")
	}
	if _, err := client.CoreV1().Pods("test").Get(context.Background(), "h-demo", metav1.GetOptions{}); err != nil {
		t.Fatalf("unowned pod was removed: %v", err)
	}
}

func TestCreatedHoneypotPodHasResourceRequestsAndLimits(t *testing.T) {
	container := createdHoneypotContainer(t)
	for _, resources := range []struct {
		name  string
		items corev1.ResourceList
	}{
		{name: "requests", items: container.Resources.Requests},
		{name: "limits", items: container.Resources.Limits},
	} {
		for _, name := range []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory} {
			quantity, ok := resources.items[name]
			if !ok || quantity.Sign() <= 0 {
				t.Errorf("honeypot container %s for %s = %v, want a positive quantity", resources.name, name, quantity)
			}
		}
	}
}

func TestCreatedHoneypotPodHasLivenessAndReadinessProbes(t *testing.T) {
	container := createdHoneypotContainer(t)
	for _, probe := range []struct {
		name  string
		probe *corev1.Probe
	}{
		{name: "liveness", probe: container.LivenessProbe},
		{name: "readiness", probe: container.ReadinessProbe},
	} {
		if probe.probe == nil {
			t.Errorf("honeypot container has no %s probe", probe.name)
			continue
		}
		if probe.probe.TCPSocket == nil {
			t.Errorf("honeypot %s probe is not a TCP socket check", probe.name)
			continue
		}
		if got := probe.probe.TCPSocket.Port.StrVal; got != "ssh" {
			t.Errorf("honeypot %s probe port = %q, want the selected service port %q", probe.name, got, "ssh")
		}
	}
}

func TestCreatedHoneypotPodUsesReadOnlyRootFilesystem(t *testing.T) {
	container := createdHoneypotContainer(t)
	if container.SecurityContext == nil || container.SecurityContext.ReadOnlyRootFilesystem == nil || !*container.SecurityContext.ReadOnlyRootFilesystem {
		t.Error("honeypot container does not enforce a read-only root filesystem")
	}
}

func TestCreatedHoneypotPodDisablesServiceAccountTokenAutomount(t *testing.T) {
	pod := createdHoneypotPod(t)
	if pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		t.Error("honeypot pod does not explicitly disable service account token automount")
	}
}

func createdHoneypotContainer(t *testing.T) corev1.Container {
	t.Helper()
	pod := createdHoneypotPod(t)
	if len(pod.Spec.Containers) != 1 {
		t.Fatalf("created honeypot pod has %d containers, want 1", len(pod.Spec.Containers))
	}
	return pod.Spec.Containers[0]
}

func createdHoneypotPod(t *testing.T) *corev1.Pod {
	t.Helper()
	client := fake.NewSimpleClientset()
	manager := New(client, "test")
	if err := manager.Create(context.Background(), "demo", "test", []string{"ssh"}); err != nil {
		t.Fatalf("create honeypot: %v", err)
	}
	pod, err := client.CoreV1().Pods("test").Get(context.Background(), "h-demo", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get created honeypot pod: %v", err)
	}
	return pod
}

type regressionRoundTripFunc func(*http.Request) (*http.Response, error)

func (f regressionRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newLogsTestManager(t *testing.T, transport http.RoundTripper) *Manager {
	t.Helper()
	client, err := kubernetes.NewForConfig(&rest.Config{
		Host:      "http://honey-operator.test",
		Transport: transport,
	})
	if err != nil {
		t.Fatalf("build logs test client: %v", err)
	}
	return New(client, "test")
}

func regressionLogsResponse(req *http.Request, reader io.Reader) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:       io.NopCloser(reader),
		Request:    req,
	}
}
