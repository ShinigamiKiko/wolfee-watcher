package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	authv1 "k8s.io/api/authentication/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	authclient "k8s.io/client-go/kubernetes/typed/authentication/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const readerAudience = "wolfee-audit-reader"
const discoveryAudience = "wolfee-audit-discovery"

func auditReaderSecret() string {
	secret := os.Getenv("AUDIT_READER_SECRET")
	if secret == os.Getenv("INTERNAL_PUSH_SECRET") {
		return ""
	}
	return secret
}

type auditReaderVerifier struct {
	discovery          bool
	client             authclient.TokenReviewInterface
	namespace, cluster string
	mu                 sync.Mutex
	cache              map[[32]byte]time.Time
}

func newReaderVerifier() (*auditReaderVerifier, error) {
	v := &auditReaderVerifier{namespace: os.Getenv("AUDIT_READER_NAMESPACE"), cluster: os.Getenv("AUDIT_READER_CLUSTER_ID"), cache: make(map[[32]byte]time.Time)}
	if v.namespace == "" {
		v.namespace = os.Getenv("POD_NAMESPACE")
	}
	if v.namespace == "" {
		raw, _ := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
		v.namespace = strings.TrimSpace(string(raw))
	}
	if v.cluster == "" {
		v.cluster = clusterctx.Local()
	}
	var cfg *rest.Config
	var err error
	if file := os.Getenv("AUDIT_READER_KUBECONFIG"); file != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", file)
		if err != nil {
			return nil, fmt.Errorf("load AUDIT_READER_KUBECONFIG: %w", err)
		}
		if !rest.IsConfigTransportTLS(*cfg) || cfg.Insecure {
			return nil, fmt.Errorf("AUDIT_READER_KUBECONFIG requires a verified HTTPS API server")
		}
	} else {
		cfg, err = rest.InClusterConfig()
		if err != nil {
			// A standalone hub can serve other routes without a local Kubernetes API.
			return v, nil
		}
	}
	cfg.Timeout = 4 * time.Second
	client, err := authclient.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("configure audit TokenReview client: %w", err)
	}
	v.client = client.TokenReviews()
	return v, nil
}
func (v *auditReaderVerifier) verify(ctx context.Context, token string) (bool, error) {
	if v.client == nil || v.namespace == "" || token == "" || len(token) > 16384 {
		return false, nil
	}
	key := sha256.Sum256([]byte(token))
	now := time.Now()
	v.mu.Lock()
	until := v.cache[key]
	v.mu.Unlock()
	if now.Before(until) {
		return true, nil
	}
	audience := readerAudience
	if v.discovery {
		audience = discoveryAudience
	}
	review, err := v.client.Create(ctx, &authv1.TokenReview{Spec: authv1.TokenReviewSpec{Token: token, Audiences: []string{audience}}}, meta.CreateOptions{})
	if err != nil {
		return false, err
	}
	status := review.Status
	prefix := "system:serviceaccount:" + v.namespace + ":"
	accountOK := status.User.Username == prefix+"sentry-audit-logtail" || status.User.Username == prefix+"block-policy-log"
	if v.discovery {
		accountOK = status.User.Username == prefix+"sentry-audit"
	}
	if len(status.User.Extra["authentication.kubernetes.io/pod-uid"]) == 0 || !status.Authenticated || !slices.Contains(status.Audiences, audience) || !accountOK {
		return false, nil
	}
	v.mu.Lock()
	if len(v.cache) >= 256 {
		clear(v.cache)
	}
	v.cache[key] = now.Add(10 * time.Second)
	v.mu.Unlock()
	return true, nil
}
func (v *auditReaderVerifier) protect(secret string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !internalAuthOK(secret, r) || v.cluster == "" || clusterctx.ForPush(r) != v.cluster {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		header := "X-Audit-Reader-Token"
		if v.discovery {
			header = "X-Audit-Discovery-Token"
		}
		ok, err := v.verify(r.Context(), r.Header.Get(header))
		if err != nil {
			http.Error(w, "reader identity unavailable", http.StatusServiceUnavailable)
			return
		}
		if !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}
func readerOrPush(secret, reader string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !internalAuthOK(secret, r) && !internalAuthOK(reader, r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}
