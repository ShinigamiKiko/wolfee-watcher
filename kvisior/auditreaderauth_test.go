package main

import (
	"context"
	authv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	kt "k8s.io/client-go/testing"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuditReaderCredential(t *testing.T) {
	t.Setenv("INTERNAL_PUSH_SECRET", "ordinary")
	t.Setenv("AUDIT_READER_SECRET", "reader")
	accepted := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }
	handler := pushSecretMiddleware(auditReaderSecret())(accepted)
	for _, tc := range []struct {
		secret string
		want   int
	}{{"reader", 204}, {"ordinary", 403}, {"", 403}} {
		req := httptest.NewRequest("POST", "/internal/push/audit-log", nil)
		req.Header.Set("X-Internal-Push-Secret", tc.secret)
		w := httptest.NewRecorder()
		handler(w, req)
		if w.Code != tc.want {
			t.Fatal(w.Code)
		}
	}
	t.Setenv("AUDIT_READER_SECRET", "ordinary")
	if auditReaderSecret() != "" {
		t.Fatal("shared credential accepted")
	}
}
func TestDiscoveryIsIsolatedFromReaders(t *testing.T) {
	for _, tc := range []struct {
		account, audience string
		want              bool
	}{
		{"sentry-audit", discoveryAudience, true}, {"sentry-audit", readerAudience, false}, {"block-policy-log", discoveryAudience, false}, {"sensor", discoveryAudience, false},
	} {
		cl := fake.NewSimpleClientset()
		cl.PrependReactor("create", "tokenreviews", func(action kt.Action) (bool, runtime.Object, error) {
			r := action.(kt.CreateAction).GetObject().(*authv1.TokenReview)
			if len(r.Spec.Audiences) != 1 || r.Spec.Audiences[0] != discoveryAudience {
				t.Fatal(r.Spec.Audiences)
			}
			r.Status = authv1.TokenReviewStatus{Authenticated: true, Audiences: []string{tc.audience}, User: authv1.UserInfo{Username: "system:serviceaccount:test:" + tc.account, Extra: map[string]authv1.ExtraValue{"authentication.kubernetes.io/pod-uid": {"test-uid"}}}}
			return true, r, nil
		})
		v := auditReaderVerifier{discovery: true, namespace: "test", client: cl.AuthenticationV1().TokenReviews(), cache: map[[32]byte]time.Time{}}
		got, err := v.verify(context.Background(), "test-token")
		if err != nil || got != tc.want {
			t.Fatalf("%v: %v %v", tc, got, err)
		}
	}
}
func TestReaderBoundIdentity(t *testing.T) {
	for _, tc := range []struct {
		account, aud, podUID string
		ok                   bool
	}{{"block-policy-log", readerAudience, "uid1", true}, {"sentry-audit-logtail", readerAudience, "uid2", true}, {"sensor", readerAudience, "uid3", false}, {"block-policy-log", "other", "uid4", false}, {"block-policy-log", readerAudience, "", false}, {"sentry-audit", discoveryAudience, "uid5", false}} {
		cl := fake.NewSimpleClientset()
		cl.PrependReactor("create", "tokenreviews", func(action kt.Action) (bool, runtime.Object, error) {
			r := action.(kt.CreateAction).GetObject().(*authv1.TokenReview)
			if len(r.Spec.Audiences) != 1 || r.Spec.Audiences[0] != readerAudience {
				t.Fatal(r.Spec.Audiences)
			}
			r.Status = authv1.TokenReviewStatus{Authenticated: true, Audiences: []string{tc.aud}, User: authv1.UserInfo{Username: "system:serviceaccount:test:" + tc.account}}
			if tc.podUID != "" {
				r.Status.User.Extra = map[string]authv1.ExtraValue{"authentication.kubernetes.io/pod-uid": {tc.podUID}}
			}
			return true, r, nil
		})
		v := auditReaderVerifier{namespace: "test", client: cl.AuthenticationV1().TokenReviews(), cache: map[[32]byte]time.Time{}}
		ok, err := v.verify(context.Background(), "opaque-test-token")
		if err != nil || ok != tc.ok {
			t.Fatal(tc, ok, err)
		}
	}
}
