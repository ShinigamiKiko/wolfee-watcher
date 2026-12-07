package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWebhookClientAuthenticationConfiguration(t *testing.T) {
	bundle, err := GenerateCert([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, bundle.CAPem, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := webhookTLSConfig(bundle.TLSConfig, path, ""); err == nil {
		t.Fatal("missing client identity must fail closed")
	}
	if _, err := webhookTLSConfig(bundle.TLSConfig, "", "kube-apiserver"); err == nil {
		t.Fatal("missing CA must fail closed")
	}
	cfg, err := webhookTLSConfig(bundle.TLSConfig, path, "kube-apiserver")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil {
		t.Fatal("client certificate verification not enabled")
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("client without verified certificate must be rejected")
	}
}

func TestWebhookMTLSRejectsMissingAndWrongClient(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	clientCert := func(cn string) tls.Certificate {
		ck, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		b, err := x509.CreateCertificate(rand.Reader, c, caCert, &ck.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{b}, PrivateKey: ck}
	}
	bundle, err := GenerateCert([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := webhookTLSConfig(bundle.TLSConfig, caPath, "kube-apiserver")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()
	for _, tc := range []struct {
		name  string
		certs []tls.Certificate
		ok    bool
	}{{"missing", nil, false}, {"wrong", []tls.Certificate{clientCert("other")}, false}, {"valid", []tls.Certificate{clientCert("kube-apiserver")}, true}} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, Certificates: tc.certs}, DisableKeepAlives: true}}
			resp, err := client.Get(srv.URL)
			if resp != nil {
				resp.Body.Close()
			}
			if (err == nil) != tc.ok {
				t.Fatalf("request success=%v, expected %v: %v", err == nil, tc.ok, err)
			}
		})
	}
}

func TestWebhookPeerAllowlist(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, invalid := range []string{"", "bad", "0.0.0.0/0", "::/0"} {
		if _, err := restrictWebhookPeers(next, invalid); err == nil {
			t.Fatalf("accepted unsafe or invalid webhook CIDR %q", invalid)
		}
	}
	h, err := restrictWebhookPeers(next, "192.0.2.1/32")
	if err != nil {
		t.Fatal(err)
	}
	for peer, want := range map[string]int{"192.0.2.1:123": 204, "192.0.2.2:123": 403} {
		req := httptest.NewRequest(http.MethodPost, "/validate", nil)
		req.RemoteAddr = peer
		req.Header.Set("X-Forwarded-For", "192.0.2.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("peer %s: got %d want %d", peer, w.Code, want)
		}
	}
}

func TestMappedWebhookPeerCIDR(t *testing.T) {
	h, err := restrictWebhookPeers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), "::ffff:192.0.2.1/128,2001:db8::1/128")
	if err != nil {
		t.Fatal(err)
	}
	for peer, want := range map[string]int{"192.0.2.1:42": 204, "[::ffff:192.0.2.1]:42": 204, "[2001:db8::1]:42": 204, "192.0.2.2:42": 403} {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = peer
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s: %d", peer, w.Code)
		}
	}
}
