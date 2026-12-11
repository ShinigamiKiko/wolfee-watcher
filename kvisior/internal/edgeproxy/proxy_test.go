package edgeproxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEdgeProxyPreservesClientTLSIdentityAndStorageResponse(t *testing.T) {
	var expectedClient [32]byte
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 1 || sha256.Sum256(r.TLS.PeerCertificates[0].Raw) != expectedClient {
			t.Error("original client certificate missing")
		}
		if r.Header.Get("X-Internal-Push-Secret") != "original-agent-secret" {
			t.Error("agent credentials changed")
		}
		if r.URL.Path != "/internal/push/scan" || r.URL.RawQuery != "cluster=original" {
			t.Errorf("request changed: %s", r.URL)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		io.Copy(w, r.Body)
	}))
	upstream.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	upstream.StartTLS()
	defer upstream.Close()
	expectedClient = sha256.Sum256(upstream.Certificate().Raw)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveEdgeProxy(ctx, listener, upstream.Listener.Addr().String()) }()
	client := upstream.Client()
	transport := client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.Certificates = upstream.TLS.Certificates
	client.Transport = transport
	defer transport.CloseIdleConnections()
	client.Timeout = 5 * time.Second
	req, err := http.NewRequest(http.MethodPost, "https://"+listener.Addr().String()+"/internal/push/scan?cluster=original", strings.NewReader("complete storage payload"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Internal-Push-Secret", "original-agent-secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(payload) != "complete storage payload" || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("response changed: status=%d body=%s err=%v", resp.StatusCode, payload, err)
	}
	if sha256.Sum256(resp.TLS.PeerCertificates[0].Raw) != sha256.Sum256(upstream.Certificate().Raw) {
		t.Fatal("TLS terminated before reaching the central server")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not close active connections on shutdown")
	}
}

func TestEdgeProxyRejectsDatabaseConfiguration(t *testing.T) {
	t.Setenv("POSTGRES_DSN", "postgres://unused")
	if err := Run(context.Background(), "127.0.0.1:0", "127.0.0.1:1"); err == nil {
		t.Fatal("proxy accepted database credentials")
	}
}
