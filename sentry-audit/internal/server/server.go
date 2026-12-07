package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/wolfee-watcher/pkg/mtls"
)

func Run(ctx context.Context, tlsCfg *tls.Config, webhookMux, apiMux http.Handler, holder *mtls.CertHolder) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	listeners := 1
	errCh := make(chan error, 2)

	var srv *http.Server
	if webhookMux != nil {
		caFile := os.Getenv("WEBHOOK_CLIENT_CA_FILE")
		commonName := os.Getenv("WEBHOOK_CLIENT_COMMON_NAME")
		configuredTLS, err := webhookTLSConfig(tlsCfg, caFile, commonName)
		if err != nil {
			return err
		}
		if caFile == "" {
			webhookMux, err = restrictWebhookPeers(webhookMux, os.Getenv("WEBHOOK_CLIENT_CIDRS"))
			if err != nil {
				return err
			}
		}
		listeners++
		srv = &http.Server{
			Addr:              ":8443",
			Handler:           webhookMux,
			TLSConfig:         configuredTLS,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			ErrorLog:          newFilteredLogger("[sentry-audit/webhook]"),
		}
		go func() {
			slog.Info("webhook_listening", "component", "sentry-audit/server", "addr", ":8443")
			err := srv.ListenAndServeTLS("", "")
			if err == http.ErrServerClosed {
				err = nil
			}
			errCh <- err
		}()
	}

	go func() {
		slog.Info("api_listening", "component", "sentry-audit/server", "addr", ":8080")
		handler := mtls.SecureMuxExcept(logRequests(apiMux), "/health")
		if holder != nil {
			errCh <- mtls.ListenWithHolder(runCtx, ":8080", handler, holder, true)
			return
		}
		errCh <- mtls.ListenAuto(runCtx, ":8080", handler, mtls.SentryAudit, true)
	}()

	first := <-errCh
	if first != nil {
		slog.Error("listener_failed", "component", "sentry-audit/server", "error", first)
	}
	cancel()
	if srv != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = srv.Shutdown(shutdownCtx)
	}
	if listeners == 1 {
		return first
	}

	second := <-errCh
	if first == nil {
		return second
	}
	if second != nil {
		slog.Error("peer_listener_failed", "component", "sentry-audit/server", "error", second)
	}
	return first
}

func webhookTLSConfig(base *tls.Config, caFile, commonName string) (*tls.Config, error) {
	if base == nil {
		return nil, fmt.Errorf("webhook TLS configuration required")
	}
	cfg := base.Clone()
	if caFile == "" && commonName == "" {
		return cfg, nil
	}
	if caFile == "" || commonName == "" {
		return nil, fmt.Errorf("WEBHOOK_CLIENT_CA_FILE and WEBHOOK_CLIENT_COMMON_NAME must both be set")
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read webhook client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("invalid webhook client CA")
	}
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	prior := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if prior != nil {
			if err := prior(state); err != nil {
				return err
			}
		}
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || state.PeerCertificates[0].Subject.CommonName != commonName {
			return fmt.Errorf("unauthorized webhook client identity")
		}
		return nil
	}
	return cfg, nil
}

// Only the socket peer is authenticated in CIDR mode. Forwarded headers are untrusted.
func restrictWebhookPeers(next http.Handler, allow string) (http.Handler, error) {
	var peers []netip.Prefix
	for _, value := range strings.Split(allow, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if prefix.Addr().Is4In6() {
			if prefix.Bits() <= 96 {
				return nil, fmt.Errorf("mapped webhook CIDR must restrict IPv4 peers")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		if err != nil || prefix.Bits() == 0 {
			return nil, fmt.Errorf("set webhook client CA and identity or explicit API server CIDRs")
		}
		peers = append(peers, prefix)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if addr, parseErr := netip.ParseAddr(host); err == nil && parseErr == nil {
			for _, prefix := range peers {
				if prefix.Contains(addr.Unmap()) {
					next.ServeHTTP(w, r)
					return
				}
			}
		}
		http.Error(w, "untrusted webhook peer", http.StatusForbidden)
	}), nil
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(rw, r)
		if r.URL.Path == "/health" {
			return
		}
		slog.Info("http_request", "component", "sentry-audit/server", "method", r.Method, "path", r.URL.Path, "status", rw.status, "duration", time.Since(start).Round(time.Millisecond), "remote_addr", r.RemoteAddr)
	})
}

type responseWriter struct {
	http.ResponseWriter
	status int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func newFilteredLogger(prefix string) *log.Logger {
	return log.New(logWriter{prefix: prefix}, "", 0)
}

type logWriter struct{ prefix string }

func (lw logWriter) Write(p []byte) (int, error) {
	msg := string(p)
	if strings.Contains(msg, "EOF") || strings.Contains(msg, "connection reset") {
		return len(p), nil
	}
	slog.Warn("http_server_error", "component", "sentry-audit/server", "listener", lw.prefix, "message", strings.TrimSpace(msg))
	return len(p), nil
}
