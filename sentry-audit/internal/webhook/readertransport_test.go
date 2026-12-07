package webhook

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuditCredentialsRequireTLS(t *testing.T) {
	for _, transport := range []http.RoundTripper{ReaderTransport{}, DiscoveryTransport{}} {
		for _, path := range []string{pathAuditLog, pathDelivery, "/internal/push/audit-log-nodes"} {
			req := httptest.NewRequest("POST", "http://test.invalid"+path, nil)
			resp, err := transport.RoundTrip(req)
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "HTTPS") {
				t.Fatalf("%T %s: %v", transport, path, err)
			}
		}
	}
}
