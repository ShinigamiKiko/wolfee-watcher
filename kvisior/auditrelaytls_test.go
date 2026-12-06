package main

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditListenerChecksVerifiedClientIdentity(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUDIT_CLIENT_CA_FILE", path)
	cfg, err := auditListenerTLS("sentry-audit")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil {
		t.Fatal("missing TLS identity requirements")
	}
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "sentry-audit"}}
	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	if cfg.VerifyConnection(cs) == nil {
		t.Fatal("unverified client accepted")
	}
	cs.VerifiedChains = [][]*x509.Certificate{{leaf}}
	if err := cfg.VerifyConnection(cs); err != nil {
		t.Fatal(err)
	}
	leaf.Subject.CommonName = "different"
	if cfg.VerifyConnection(cs) == nil {
		t.Fatal("wrong client identity accepted")
	}
}

func TestAlternateAuditListenerRejectsSharedSecretAlone(t *testing.T) {
	t.Setenv("AUDIT_CLIENT_CA_FILE", "configured")
	handler := auditSenderOnly(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	for _, scheme := range []string{"http", "https"} {
		req := httptest.NewRequest("POST", scheme+"://local/internal/push/audit", nil)
		req.Header.Set("X-Internal-Push-Secret", "platform")
		w := httptest.NewRecorder()
		handler(w, req)
		if w.Code != 403 {
			t.Fatalf("%s: %d", scheme, w.Code)
		}
	}
}
func TestRelayVerifiesReceiver(t *testing.T) {
	if _, err := auditRelay("http://receiver.invalid", "test", nil); err == nil {
		t.Fatal("HTTP accepted")
	}
	good := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer good.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: good.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	transport, err := auditRelayTransport(nil, ca)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	res, err := client.Get(good.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 204 {
		t.Fatal(res.StatusCode)
	}
	transport.TLSClientConfig.ServerName = "different.invalid"
	transport.CloseIdleConnections()
	if res, err := client.Get(good.URL); err == nil {
		res.Body.Close()
		t.Fatal("incorrect receiver identity accepted")
	}
}
