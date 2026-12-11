package edgeproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/wolfee-watcher/pkg/mtls"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"
)

func AnomalyReadPath(path string) bool {
	return path == "/api/anomalies" || path == "/api/events/stream" || path == "/api/stats"
}

// Preserve the collectors' in-cluster service identity during centralization.
func ServeAnomalyReads(ctx context.Context, addr, base, ca, cluster, key string) error {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || cluster == "" || len(key) < 32 {
		return errors.New("invalid anomaly reader configuration")
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("invalid hub CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: 15 * time.Second}
	defer transport.CloseIdleConnections()
	proxy := &httputil.ReverseProxy{Transport: transport, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(u)
		pr.Out.URL.Path = "/internal/cluster-anomaly" + pr.In.URL.Path
		pr.Out.URL.RawPath = ""
		pr.Out.Header = make(http.Header)
		pr.Out.Header.Set("X-Cluster-ID", cluster)
		pr.Out.Header.Set("Authorization", "Bearer "+key)
	}, FlushInterval: -1}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if !AnomalyReadPath(r.URL.Path) || r.URL.RawPath != "" {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	return mtls.ListenAuto(ctx, addr, mtls.RequireServiceExcept(h, []mtls.ServiceType{mtls.Kvisior}, "/health"), mtls.AnomalyDetector, true)
}
