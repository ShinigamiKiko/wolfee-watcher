package webhook

import (
	"errors"
	"net/http"
	"os"
	"strings"
)

// Open the projected volume for each delivery so kubelet rotation is picked up without a restart.
type ReaderTransport struct{}

func (ReaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == pathAuditLog || req.URL.Path == "/internal/push/audit-log-status" {
		raw, err := os.ReadFile("/var/run/wolfee-audit/token")
		if err != nil {
			return nil, err
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			return nil, errors.New("missing projected audit reader identity")
		}
		req = req.Clone(req.Context())
		req.Header.Set("X-Audit-Reader-Token", token)
	}
	return http.DefaultTransport.RoundTrip(req)
}
