package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
)

// Enforce the sender identity on the common mux too, including the browser and federation ports.
func auditSenderOnly(next http.HandlerFunc) http.HandlerFunc {
	if os.Getenv("AUDIT_CLIENT_CA_FILE") == "" {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "sentry-audit" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// Internal audit listeners authenticate service certificates in addition to the projected identity.
func auditListenerTLS(expectedCN string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	ca := os.Getenv("AUDIT_CLIENT_CA_FILE")
	if ca == "" {
		return cfg, nil
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return nil, err
	}
	cfg.ClientCAs = x509.NewCertPool()
	if !cfg.ClientCAs.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("empty audit client CA")
	}
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0].Subject.CommonName != expectedCN {
			return fmt.Errorf("unexpected audit client identity")
		}
		return nil
	}
	return cfg, nil
}

// The dedicated receiver presents a service certificate for its DNS name.
func auditRelayTransport(base http.RoundTripper, caFile string) (*http.Transport, error) {
	if base == nil {
		base = http.DefaultTransport
	}
	original, ok := base.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("audit relay requires a TLS-capable HTTP transport")
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("empty audit receiver CA bundle")
	}
	transport := original.Clone()
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if original.TLSClientConfig != nil {
		cfg.MinVersion = max(cfg.MinVersion, original.TLSClientConfig.MinVersion)
		cfg.Certificates = original.TLSClientConfig.Certificates
		cfg.GetClientCertificate = original.TLSClientConfig.GetClientCertificate
	}
	cfg.RootCAs = roots
	transport.TLSClientConfig = cfg
	return transport, nil
}
