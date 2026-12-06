package blockpolicy

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/utils/ptr"
)

// Exercise each switch independently via server-side dry-run. The disposable API
// must accept privileged and Windows HostProcess input for admission to evaluate it.
func testCatalog(t *testing.T, ctx context.Context, prefix, ns string, api coreclient.CoreV1Interface, warnings *warningList, writer, cleaner *Client) {
	cases := []struct{ id, pod, container string }{
		{"onlyimage", "", `{"image":"docker.io/library/nginx"}`},
		{"localimage", "", `{"imagePullPolicy":"Never"}`},
		{"privileged", "", `{"securityContext":{"privileged":true}}`},
		{"nonroot", "", `{"securityContext":{"runAsUser":0}}`},
		{"escalate", "", `{"securityContext":{"allowPrivilegeEscalation":true}}`},
		{"hostpath", `{"volumes":[{"name":"volume","hostPath":{"path":"/tmp"}}]}`, ""},
		{"writable", "", `{"securityContext":{"readOnlyRootFilesystem":false}}`},
		{"emptylimit", `{"volumes":[{"name":"volume","emptyDir":{"sizeLimit":"0"}}]}`, ""},
		{"hostpid", `{"hostPID":true}`, ""},
		{"hostipc", `{"hostIPC":true}`, ""},
		{"sharedpid", `{"shareProcessNamespace":true}`, ""},
		{"hostprocess", `{"hostNetwork":true,"securityContext":{"windowsOptions":{"hostProcess":true}}}`, ""},
		{"hostnet", `{"hostNetwork":true}`, ""},
		{"hostport", "", `{"ports":[{"containerPort":8080,"hostPort":8080}]}`},
		{"netraw", "", `{"securityContext":{"capabilities":{"add":["NET_RAW"]}}}`},
		{"capadd", "", `{"securityContext":{"capabilities":{"add":["CHOWN"]}}}`},
		{"capdrop", "", `{"securityContext":{"capabilities":{"drop":["CHOWN"]}}}`},
		{"requests", "", `{"resources":{"requests":{"cpu":"0"}}}`},
		{"memlimit", "", `{"resources":{"limits":{"memory":"0"}}}`},
	}
	if len(cases) != len(catalog.Rules) {
		t.Fatal("catalog and admission fixtures differ")
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			name := prefix + "-" + tc.id
			s := Selection{Name: name, Namespace: ns, Mode: "Warn", Rules: []string{tc.id}}
			if tc.id == "onlyimage" {
				s.Images = &ImageFilter{"regex", []string{`harbor\.rabota\.ru/.+`}}
			}
			pair, err := Build(s)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = cleaner.admissions.ValidatingAdmissionPolicyBindings().Delete(context.Background(), name, meta.DeleteOptions{})
				_ = cleaner.admissions.ValidatingAdmissionPolicies().Delete(context.Background(), name, meta.DeleteOptions{})
			})
			if _, err = writer.Create(ctx, pair); err != nil {
				t.Fatal(err)
			}
			pod := core.Pod{ObjectMeta: meta.ObjectMeta{GenerateName: "rule-"}, Spec: core.PodSpec{AutomountServiceAccountToken: ptr.To(false), Containers: []core.Container{{Name: "app", Image: "harbor.rabota.ru/proxy/app:1"}}}}
			if tc.pod != "" {
				if err = json.Unmarshal([]byte(tc.pod), &pod.Spec); err != nil {
					t.Fatal(err)
				}
			}
			if tc.container != "" {
				if err = json.Unmarshal([]byte(tc.container), &pod.Spec.Containers[0]); err != nil {
					t.Fatal(err)
				}
			}
			deadline := time.Now().Add(10 * time.Second)
			for {
				*warnings = nil
				_, err = api.Pods(ns).Create(ctx, &pod, meta.CreateOptions{DryRun: []string{meta.DryRunAll}})
				if err != nil {
					t.Fatal(err)
				}
				message := catalog.Rules[tc.id].Name
				if tc.id == "onlyimage" {
					message = "Image name is outside the allowlist."
				}
				if slices.ContainsFunc(*warnings, func(w string) bool { return strings.Contains(w, "'"+name+"'") && strings.HasSuffix(w, message) }) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("missing admission warning for %s", tc.id)
				}
				time.Sleep(150 * time.Millisecond)
			}
		})
	}
}
