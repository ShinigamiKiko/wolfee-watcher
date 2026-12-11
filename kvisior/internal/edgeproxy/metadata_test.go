package edgeproxy

import (
	"net/http/httptest"
	"testing"
)

func TestMetadataAllowsOnlyDetectorReads(t *testing.T) {
	for _, c := range []struct {
		method, path string
		allowed      bool
	}{
		{"GET", "/api/v1/pods?watch=true", true},
		{"GET", "/api/v1/namespaces/default/pods/demo", true},
		{"GET", "/apis/networking.k8s.io/v1/networkpolicies", true},
		{"GET", "/api/v1/secrets", false},
		{"GET", "/api/v1/namespaces/default/pods/demo/exec", false},
		{"POST", "/api/v1/pods", false},
		{"GET", "/api/v1/namespaces/default/pods/..", false},
		{"GET", "/api/v1/namespaces/default/pods/%2e%2e", false},
	} {
		r := httptest.NewRequest(c.method, c.path, nil)
		if metadataRequestAllowed(r) != c.allowed {
			t.Errorf("%s %s", c.method, c.path)
		}
	}
}
