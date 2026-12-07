package main

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	authv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/clientcmd"
	api "k8s.io/client-go/tools/clientcmd/api"
)

func TestAuditDeliveryRequiresTLSBeforeStartup(t *testing.T) {
	t.Setenv("POSTGRES_DSN", "")
	t.Setenv("INTERNAL_PUSH_SECRET", "")
	for _, tc := range []struct{ name, mode, addr, cert, key, want string }{
		{"no ingest address", "ingest", "", "", "", "KVISIOR_TLS_ADDR"},
		{"no serving files", "ingest", ":8443", "", "", "KVISIOR_TLS_CERT_FILE"},
		{"missing key", "ingest", ":8443", "cert", "", "KVISIOR_TLS_KEY_FILE"},
		{"unreadable serving identity", "ingest", ":8443", "missing-cert", "missing-key", "audit TLS serving identity"},
		{"worker needs no listener", "audit-worker", "", "", "", "POSTGRES_DSN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KVISIOR_TLS_ADDR", tc.addr)
			t.Setenv("KVISIOR_TLS_CERT_FILE", tc.cert)
			t.Setenv("KVISIOR_TLS_KEY_FILE", tc.key)
			err := runAuditDelivery(context.Background(), tc.mode)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}

func TestRemoteReaderIdentity(t *testing.T) {
	t.Setenv("AUDIT_READER_CLUSTER_ID", "source")
	t.Setenv("POD_NAMESPACE", "central-security")
	t.Setenv("AUDIT_READER_NAMESPACE", "source-security")
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer test-reviewer" {
			t.Errorf("unexpected TokenReview request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var review authv1.TokenReview
		if _, _, err = scheme.Codecs.UniversalDeserializer().Decode(body, nil, &review); err != nil {
			t.Error(err)
			return
		}
		if len(review.Spec.Audiences) != 1 || review.Spec.Audiences[0] != readerAudience {
			t.Errorf("unexpected audience %v", review.Spec.Audiences)
		}
		review.TypeMeta = metav1.TypeMeta{APIVersion: "authentication.k8s.io/v1", Kind: "TokenReview"}
		review.Status = authv1.TokenReviewStatus{Authenticated: true, Audiences: []string{readerAudience}, User: authv1.UserInfo{
			Username: "system:serviceaccount:" + review.Spec.Token + ":block-policy-log",
			Extra:    map[string]authv1.ExtraValue{"authentication.kubernetes.io/pod-uid": {"test-pod-uid"}},
		}}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(&review); err != nil {
			t.Error(err)
		}
	}))
	defer upstream.Close()

	cfg := api.NewConfig()
	cfg.CurrentContext = "source"
	cfg.Contexts["source"] = &api.Context{Cluster: "source", AuthInfo: "reviewer"}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})
	cfg.Clusters["source"] = &api.Cluster{Server: upstream.URL, CertificateAuthorityData: ca}
	cfg.AuthInfos["reviewer"] = &api.AuthInfo{Token: "test-reviewer"}
	file := filepath.Join(t.TempDir(), "kubeconfig")
	if err := clientcmd.WriteToFile(*cfg, file); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUDIT_READER_KUBECONFIG", file)
	verifier, err := newReaderVerifier()
	if err != nil {
		t.Fatal(err)
	}
	handler := verifier.protect("reader-secret", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, tc := range []struct {
		cluster, namespace string
		status             int
	}{
		{"source", "source-security", http.StatusNoContent},
		{"source", "central-security", http.StatusForbidden},
		{"central", "source-security", http.StatusForbidden},
	} {
		r := httptest.NewRequest(http.MethodPost, "https://receiver/internal/push/audit-log", nil)
		r.TLS.PeerCertificates = []*x509.Certificate{{Subject: pkix.Name{OrganizationalUnit: []string{"cluster:" + tc.cluster}}}}
		r.Header.Set("X-Internal-Push-Secret", "reader-secret")
		r.Header.Set("X-Audit-Reader-Token", tc.namespace)
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != tc.status {
			t.Errorf("cluster %s namespace %s: got %d want %d", tc.cluster, tc.namespace, w.Code, tc.status)
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, err := newReaderVerifier(); err == nil {
		t.Fatal("expected an error for a missing remote kubeconfig")
	}
}
