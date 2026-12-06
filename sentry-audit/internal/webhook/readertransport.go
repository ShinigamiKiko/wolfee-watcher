package webhook

import (
	"errors"
	"net/http"
	"os"
	"strings"
)

// Open the projected volume for each delivery so kubelet rotation is picked up without a restart.
type ReaderTransport struct{ Base http.RoundTripper }

func (t ReaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	attach := req.URL.Path == pathAuditLog || req.URL.Path == "/internal/push/audit-log-status"
	return sendAuthenticated(t.Base, req, attach, "/var/run/wolfee-audit/token", "X-Audit-Reader-Token")
}

type DiscoveryTransport struct{ Base http.RoundTripper }

func (t DiscoveryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return sendAuthenticated(t.Base, req, req.URL.Path == "/internal/push/audit-log-nodes", "/var/run/wolfee-audit-discovery/token", "X-Audit-Discovery-Token")
}

func sendAuthenticated(base http.RoundTripper, req *http.Request, attach bool, tokenFile, header string) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host == "" || req.URL.User != nil {
		return nil, errors.New("audit delivery requires an HTTPS origin")
	}
	if attach {
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			return nil, err
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			return nil, errors.New("missing projected audit identity")
		}
		req = req.Clone(req.Context())
		req.Header.Set(header, token)
	}
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}
