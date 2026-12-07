package webhook

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"os"
)

type deliveryTransport struct {
	origin string
	base   http.RoundTripper
}

// Bind credentials to the configured HTTPS origin, including redirected requests.
func NewDeliveryTransport(endpoint, caFile string) (http.RoundTripper, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("audit delivery requires an HTTPS endpoint")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("invalid audit delivery CA")
		}
	}
	tr.TLSClientConfig = cfg
	return deliveryTransport{origin: u.Host, base: tr}, nil
}

func (t deliveryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != t.origin || req.URL.User != nil {
		return nil, fmt.Errorf("refusing to forward audit credentials outside configured HTTPS origin")
	}
	return t.base.RoundTrip(req)
}
