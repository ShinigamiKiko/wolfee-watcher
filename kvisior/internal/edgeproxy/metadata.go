package edgeproxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"time"

	"k8s.io/client-go/rest"
)

// Only the resources used by the detector informers are available through this listener.
var metadataPath = regexp.MustCompile(`^(/api/v1/(pods|services|namespaces)|/api/v1/namespaces/[a-z0-9.-]+/pods/[a-z0-9.-]+|/apis/apps/v1/replicasets|/apis/apps/v1/namespaces/[a-z0-9.-]+/replicasets/[a-z0-9.-]+|/apis/networking.k8s.io/v1/(namespaces/[a-z0-9.-]+/)?networkpolicies)$`)

func metadataRequestAllowed(r *http.Request) bool {
	return r.Method == http.MethodGet && path.Clean(r.URL.Path) == r.URL.Path && r.URL.RawPath == "" && metadataPath.MatchString(r.URL.Path)
}
func ServeMetadata(ctx context.Context, address, ca, cert, key, hubName string) error {
	tlsConfig, err := serverTLS(ca, cert, key, hubName)
	if err != nil {
		return err
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	target, err := url.Parse(cfg.Host)
	if err != nil {
		return err
	}
	transport, err := rest.TransportFor(cfg)
	if err != nil {
		return err
	}
	proxy := &httputil.ReverseProxy{Transport: transport, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		pr.Out.Header = make(http.Header)
		pr.Out.Header.Set("Accept", "application/json")
	}, FlushInterval: -1}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !metadataRequestAllowed(r) {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: address, Handler: handler, TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	err = srv.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
