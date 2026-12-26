package main

import (
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/pkg/mtls"
)

type backend struct {
	prefix  string
	host    string
	timeout time.Duration
}

func backends() []backend {
	return []backend{
		{"/api/", mtls.ServiceHost("tracee-bridge", 8081), 0},
		{"/scanner/", mtls.ServiceHost("scanner-agent", 9090), 10 * time.Minute},
		{"/sensor/", mtls.ServiceHost("sensor", 8080), 5 * time.Minute},
		{"/sentry/", mtls.ServiceHost("sentry-audit", 8080), 30 * time.Second},
		{"/anomaly/", mtls.ServiceHost("anomaly-detector", 8080), 0},
		{"/honey/", mtls.ServiceHost("honey-operator", 9095), 0},
		{"/audit/", mtls.ServiceHost("audit-runner", 8080), 2 * time.Minute},
	}
}

func registerBackendProxies(mux *http.ServeMux, scheme string, baseTransport http.RoundTripper, authed func(http.Handler) http.Handler, fed *federation, detectors map[string]http.Handler) {
	for _, b := range backends() {
		target, err := url.Parse(scheme + "://" + b.host)
		if err != nil {
			slog.Error("proxy_backend_invalid", "component", "kvisior/proxy", "host", b.host, "error", err)
			os.Exit(1)
		}

		c := &http.Client{
			Transport: baseTransport,
			Timeout:   b.timeout,
		}

		prefix := b.prefix
		flushInterval := -1 * time.Second
		if prefix == "/api/" || prefix == "/anomaly/" {
			flushInterval = 200 * time.Millisecond
		}
		proxy := &httputil.ReverseProxy{
			Rewrite: func(req *httputil.ProxyRequest) {
				req.SetURL(target)
				stripped := strings.TrimPrefix(req.In.URL.Path, strings.TrimSuffix(prefix, "/"))
				if stripped == "" {
					stripped = "/"
				}
				req.Out.URL.Path = stripped
				req.Out.URL.RawPath = ""
				req.Out.Host = target.Host
			},
			Transport:     c.Transport,
			FlushInterval: flushInterval,
			ModifyResponse: func(resp *http.Response) error {
				isSSE := false
				if resp.Request != nil {
					p := resp.Request.URL.Path
					if prefix == "/anomaly/" && p == "/api/events/stream" {
						isSSE = true
					}
					if prefix == "/scanner/" && p == "/stream" {
						isSSE = true
					}
				}
				if isSSE {
					resp.Header.Set("Cache-Control", "no-cache, no-transform")
					resp.Header.Set("X-Accel-Buffering", "no")
					resp.Header.Del("Content-Length")
				}
				return nil
			},

			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				if err.Error() == "context canceled" {
					return
				}
				slog.Warn("proxy_failed", "component", "kvisior/proxy", "method", r.Method, "path", r.URL.Path, "error", err)
				w.WriteHeader(http.StatusBadGateway)
			},
		}

		handler := fed.route(proxy)
		if prefix == "/sensor/" && fed != nil && fed.st != nil {
			// Only the UI tier owns user intent. A federated proxy has no store.
			mux.Handle("POST /sensor/api/forensic/watch/{ns}/{pod}",
				authed(mutationsRequireAdmin(manualWatchHandler(fed.st, handler))))
		}
		if prefix == "/anomaly/" && len(detectors) > 0 {
			fallback := handler
			handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := clusterctx.ForRead(r)
				if detector := detectors[id]; detector != nil {
					ep, err := fed.endpoint(r.Context(), id)
					if err != nil || !ep.enabled {
						writeFederationError(w, http.StatusServiceUnavailable, "cluster unavailable", id)
						return
					}
					http.StripPrefix("/anomaly", detector).ServeHTTP(w, r)
					return
				}
				fallback.ServeHTTP(w, r)
			})
		}
		mux.Handle(prefix, authed(mutationsRequireAdmin(handler)))
		slog.Debug("proxy_registered", "component", "kvisior/proxy", "prefix", prefix, "scheme", scheme, "host", b.host, "timeout", b.timeout)
	}
}
