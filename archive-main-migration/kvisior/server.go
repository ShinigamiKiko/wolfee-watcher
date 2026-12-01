package main

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	kafkaconsumer "github.com/wolfee-watcher/kvisior/internal/kafka"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

//go:embed all:dist
var uiFiles embed.FS

func uiHandler() (http.Handler, error) {
	distFS, err := fs.Sub(uiFiles, "dist")
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServer(http.FS(distFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		if path != "" {
			if _, err := fs.Stat(distFS, path); err == nil {
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store, no-cache")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'")
		w.Header().Set("X-Frame-Options", "sameorigin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		http.ServeFileFS(w, r, distFS, "index.html")
	}), nil
}

func healthHandler(st *store.Store, consumer *kafkaconsumer.Consumer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if os.Getenv("POSTGRES_DSN") != "" && st == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"status":"degraded","service":"kvisior","reason":"postgres unavailable"}`))
			return
		}
		body := map[string]any{"status": "ok", "service": "kvisior"}
		if consumer != nil {
			malformed, dlqDelivered, dlqFailed := consumer.MalformedStats()
			body["malformed_events"] = malformed
			body["malformed_live_events"] = kafkaconsumer.LiveMalformedCount()
			body["dlq_delivered"] = dlqDelivered
			body["dlq_failed"] = dlqFailed
			body["policy_stale_sec"] = consumer.RulesStaleFor().Seconds()
		}
		json.NewEncoder(w).Encode(body)
	}
}

func serve(ctx context.Context, addr string, handler http.Handler) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	var tlsSrv *http.Server
	if tlsAddr := os.Getenv("KVISIOR_TLS_ADDR"); tlsAddr != "" {
		certFile, keyFile := os.Getenv("KVISIOR_TLS_CERT_FILE"), os.Getenv("KVISIOR_TLS_KEY_FILE")
		if certFile == "" || keyFile == "" {
			return errors.New("KVISIOR_TLS_ADDR needs KVISIOR_TLS_CERT_FILE and KVISIOR_TLS_KEY_FILE")
		}
		tlsSrv = &http.Server{
			Addr:              tlsAddr,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		}
		go func() {
			slog.Info("tls_listening", "component", "kvisior/main", "addr", tlsAddr)
			if err := tlsSrv.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
				slog.Error("tls_server_failed", "component", "kvisior/main", "error", err)
				os.Exit(1)
			}
		}()
	}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if tlsSrv != nil {
			_ = tlsSrv.Shutdown(shutdownCtx)
		}
		if err := srv.Shutdown(shutdownCtx); err != nil {
			slog.Error("shutdown_failed", "component", "kvisior/main", "error", err)
		}
	}()

	slog.Info("server_listening", "component", "kvisior/main", "addr", addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	<-stopped
	return nil
}
