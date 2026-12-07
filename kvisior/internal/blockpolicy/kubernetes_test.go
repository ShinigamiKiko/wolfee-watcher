package blockpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/utils/ptr"
)

type warningList []string

func TestRetryWithLegacyPolicyMessages(t *testing.T) {
	s := Selection{Name: "test-legacy", Namespace: "*", Mode: "Deny", CIS: true}
	pair, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	old, err := build(s, legacyMessages)
	if err != nil {
		t.Fatal(err)
	}
	if !sameManagedSpec(old.Policy, pair.Policy) {
		t.Fatal("an existing policy with the same rules should be reusable")
	}
	old.Policy.Spec.Validations[0].Expression = "true"
	if sameManagedSpec(old.Policy, pair.Policy) {
		t.Fatal("changed validation must conflict")
	}
}

func (w *warningList) HandleWarningHeader(_ int, _ string, text string) { *w = append(*w, text) }
func TestBuildSelection(t *testing.T) {
	s := Selection{Name: "example", Namespace: "blue", Mode: "Deny", CIS: true, Rules: []string{"hostpid", "onlyimage"}, Images: &ImageFilter{"mask", []string{"harbor.rabota.ru/*"}}}
	p, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Policy.Spec.Validations) != 13 || p.Binding.Spec.MatchResources.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "blue" {
		t.Fatal("incorrect deduplication or scope")
	}
	s.Images.Patterns = []string{"invalid/registry/*"}
	if _, err = Build(s); err == nil {
		t.Fatal("invalid registry accepted")
	}
}

// Point this explicitly at a disposable control plane. No default kubeconfig is used.
func TestKubernetesAdmission(t *testing.T) {
	path := os.Getenv("BLOCK_POLICY_TEST_KUBECONFIG")
	if path == "" {
		t.Skip("requires a disposable Kubernetes API server")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	admin, err := clientcmd.BuildConfigFromFlags("", path)
	if err != nil {
		t.Fatal(err)
	}
	var warnings warningList
	admin.WarningHandler = &warnings
	coreAPI, err := coreclient.NewForConfig(admin)
	if err != nil {
		t.Fatal(err)
	}
	cfg := admin
	if token := os.Getenv("BLOCK_POLICY_TEST_TOKEN_FILE"); token != "" {
		cfg = rest.AnonymousClientConfig(admin)
		cfg.BearerTokenFile = token
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cleanup, err := NewClient(admin)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("bp-%d", time.Now().UnixNano())
	ns := id + "-ns"
	c.alertNames[id] = true // The disposable fixture explicitly opts in this generated name.
	h := &Handler{Client: c}
	post := func(s Selection) (int, string) {
		t.Helper()
		scope := "namespace"
		if s.Namespace == "*" {
			scope = "cluster"
			s.Namespace = ""
		}
		body, _ := json.Marshal(struct {
			Selection
			Scope string `json:"scope"`
		}{s, scope})
		req := httptest.NewRequest(http.MethodPost, Path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	s := Selection{Name: id, Namespace: ns, Mode: "Deny", CIS: true, Alerts: true, Images: &ImageFilter{"mask", []string{"harbor.rabota.ru/*"}}}
	for _, g := range catalog.Groups {
		s.Rules = append(s.Rules, g.Keys...)
	}
	t.Cleanup(func() {
		_ = cleanup.admissions.ValidatingAdmissionPolicyBindings().Delete(context.Background(), id, meta.DeleteOptions{})
		_ = cleanup.admissions.ValidatingAdmissionPolicies().Delete(context.Background(), id, meta.DeleteOptions{})
	})
	// Create before the target namespace exists. Retry must converge on the same pair.
	for range 2 {
		code, msg := post(s)
		if code != 201 {
			t.Fatalf("create: %d %s", code, msg)
		}
	}
	s.Mode = "Warn"
	if code, _ := post(s); code != 409 {
		t.Fatalf("conflicting retry: %d", code)
	}
	policy, err := c.admissions.ValidatingAdmissionPolicies().Get(ctx, id, meta.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		policy, err = c.Alerts(ctx, id, policyVersion{policy.UID, policy.ResourceVersion}, enabled)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{ns, ns + "-outside"} {
		_, err = coreAPI.Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: name}}, meta.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := coreAPI.Namespaces().Delete(cleanupCtx, name, meta.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
				t.Errorf("clean up namespace %s: %v", name, err)
			}
		})
		_, err = coreAPI.ServiceAccounts(name).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "default"}}, meta.CreateOptions{})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	pod := func(namespace, image string, hostPID, dry bool) error {
		opts := meta.CreateOptions{}
		if dry {
			opts.DryRun = []string{meta.DryRunAll}
		}
		_, err := coreAPI.Pods(namespace).Create(ctx, &core.Pod{ObjectMeta: meta.ObjectMeta{GenerateName: "workload-"}, Spec: core.PodSpec{HostPID: hostPID, AutomountServiceAccountToken: ptr.To(false), Containers: []core.Container{{Name: "app", Image: image}}}}, opts)
		return err
	}
	until := time.Now().Add(20 * time.Second)
	for {
		err = pod(ns, "harbor.rabota.ru/proxy/app:1", true, true)
		if err != nil && strings.Contains(err.Error(), id) && strings.Contains(err.Error(), "PID") {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("deny not effective: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err = pod(ns, "harbor.rabota.ru/proxy/app:1", false, false); err != nil {
		t.Fatalf("permitted pod: %v", err)
	}
	if err = pod(ns, "docker.io/library/nginx", false, false); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("registry deny: %v", err)
	}
	if err = pod(ns+"-outside", "docker.io/library/nginx", true, true); err != nil {
		t.Fatalf("scope: %v", err)
	}
	warn := s
	warn.Name = id + "-warn"
	warn.Namespace = "*"
	warn.Rules = []string{"hostpid"}
	warn.CIS = false
	warn.Images = nil
	t.Cleanup(func() {
		_ = cleanup.admissions.ValidatingAdmissionPolicyBindings().Delete(context.Background(), warn.Name, meta.DeleteOptions{})
		_ = cleanup.admissions.ValidatingAdmissionPolicies().Delete(context.Background(), warn.Name, meta.DeleteOptions{})
	})
	if code, msg := post(warn); code != 201 {
		t.Fatalf("warn: %d %s", code, msg)
	}
	until = time.Now().Add(20 * time.Second)
	for {
		warnings = nil
		err = pod(ns+"-outside", "nginx", true, true)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(warnings, " "), warn.Name) {
			break
		}
		if time.Now().After(until) {
			t.Fatal("expected admission warning")
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Log("verified create, retry, conflict, Deny, Warn, future namespace, real Pod creation, outside scope and image filtering")
	testCatalog(t, ctx, id, ns+"-outside", coreAPI, &warnings, c, cleanup)
}
