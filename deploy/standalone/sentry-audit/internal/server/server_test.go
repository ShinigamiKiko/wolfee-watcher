package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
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

func TestRunWebhookServerTimesOutIncompleteHeaders(t *testing.T) {
	bundle, err := GenerateCert([]string{"localhost"})
	if err != nil {
		t.Fatalf("generate test certificate: %v", err)
	}
	certificate := bundle.TLSConfig.Certificates[0]
	key, ok := certificate.PrivateKey.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("test certificate key has type %T, want *rsa.PrivateKey", certificate.PrivateKey)
	}
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	files := map[string]struct {
		path string
		data []byte
	}{
		"MTLS_CA_FILE": {
			path: caPath,
			data: bundle.CAPem,
		},
		"MTLS_CERT_FILE": {
			path: certPath,
			data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}),
		},
		"MTLS_KEY_FILE": {
			path: keyPath,
			data: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
		},
	}
	for name, file := range files {
		if err := os.WriteFile(file.path, file.data, 0o600); err != nil {
			t.Fatalf("write %s test file: %v", name, err)
		}
		t.Setenv(name, file.path)
	}
	t.Setenv("CERT_SERVER_ADDR", "")
	t.Setenv("MTLS_REQUIRED", "false")
	t.Setenv("WEBHOOK_CLIENT_CIDRS", "127.0.0.1/32")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	webhookAddr := listener.Addr().String()
	listener.Close()

	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() {
		runErr <- runOnAddresses(ctx, bundle.TLSConfig, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), webhookAddr, "127.0.0.1:0")
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-runErr:
			if err != nil {
				t.Errorf("Run() error during shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run() did not stop after context cancellation")
		}
	})

	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", webhookAddr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		select {
		case err := <-runErr:
			t.Fatalf("Run() exited before accepting connections: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("webhook listener did not become ready: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: time.Second},
		"tcp",
		webhookAddr,
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		t.Fatalf("connect to webhook TLS listener: %v", err)
	}
	defer conn.Close()
	if _, err := fmt.Fprint(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nX-Incomplete: "); err != nil {
		t.Fatalf("write incomplete headers: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(7 * time.Second)); err != nil {
		t.Fatalf("set client read deadline: %v", err)
	}

	_, err = conn.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("incomplete headers unexpectedly received a response")
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatal("webhook server did not close incomplete headers before the client deadline")
	}
}

func TestWebhookPeerAllowlist(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, invalid := range []string{"", "bad", "0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96"} {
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
