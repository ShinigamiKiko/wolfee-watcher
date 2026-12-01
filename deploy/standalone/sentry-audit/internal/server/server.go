package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/wolfee-watcher/pkg/mtls"
)

func Run(ctx context.Context, tlsCfg *tls.Config, webhookMux, apiMux http.Handler) error {
	return runOnAddresses(ctx, tlsCfg, webhookMux, apiMux, ":8443", ":8080")
}

func runOnAddresses(ctx context.Context, tlsCfg *tls.Config, webhookMux, apiMux http.Handler, webhookAddr, apiAddr string) error {
	configuredTLS, err := webhookTLSConfig(tlsCfg, os.Getenv("WEBHOOK_CLIENT_CA_FILE"), os.Getenv("WEBHOOK_CLIENT_COMMON_NAME"))
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)

	srv := &http.Server{
		Addr:              webhookAddr,
		Handler:           webhookMux,
		TLSConfig:         configuredTLS,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          newFilteredLogger("[sentry-audit/webhook]"),
	}

	go func() {
		log.Printf("[sentry-audit] webhook TLS listener on :8443")
		err := srv.ListenAndServeTLS("", "")
		if err == http.ErrServerClosed {
			err = nil
		}
		errCh <- err
	}()

	go func() {
		log.Printf("[sentry-audit] API mTLS listener on :8080")
		errCh <- mtls.ListenAuto(runCtx, apiAddr, mtls.SecureMuxExcept(logRequests(apiMux), "/health"), mtls.SentryAudit, true)
	}()

	first := <-errCh
	if first != nil {
		log.Printf("[sentry-audit] listener exited with error: %v — shutting down peer listener", first)
	}
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = srv.Shutdown(shutdownCtx)

	second := <-errCh
	if first == nil {
		return second
	}
	if second != nil {
		log.Printf("[sentry-audit] peer listener also exited with error: %v", second)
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

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(rw, r)
		log.Printf("[sentry-audit] %s %s → %d (%s) from %s",
			r.Method, r.URL.Path, rw.status,
			time.Since(start).Round(time.Millisecond),
			r.RemoteAddr)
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
	log.Printf("%s %s", lw.prefix, strings.TrimSpace(msg))
	return len(p), nil
}
