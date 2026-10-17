package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"github.com/wolfee-watcher/pkg/mtls"
	"google.golang.org/grpc/credentials"
)

type backendTLS struct {
	scheme    string
	transport http.RoundTripper
	grpcCreds credentials.TransportCredentials
}

func setupBackendTLS(ctx context.Context) (backendTLS, error) {
	cfg := backendTLS{scheme: "http", transport: http.DefaultTransport}

	if os.Getenv("CERT_SERVER_ADDR") != "" {
		holder, err := mtls.NewCertHolder(ctx, mtls.Kvisior)
		if err != nil {
			return cfg, fmt.Errorf("cert-server: %w", err)
		}
		client, err := mtls.NewSecureClientFromHolder(holder)
		if err != nil {
			return cfg, fmt.Errorf("mtls client: %w", err)
		}
		caPool := x509.NewCertPool()
		caPool.AppendCertsFromPEM(holder.CA())
		cfg.scheme = "https"
		cfg.transport = client.Transport
		cfg.grpcCreds = credentials.NewTLS(&tls.Config{
			GetCertificate: holder.GetCertificate,
			ClientAuth:     tls.RequireAndVerifyClientCert,
			ClientCAs:      caPool,
			MinVersion:     tls.VersionTLS13,
		})
		slog.Info("mtls_dynamic", "component", "kvisior/main")
		return cfg, nil
	}

	certs, err := mtls.TryLoad()
	if err != nil {
		return cfg, fmt.Errorf("load mtls certs: %w", err)
	}
	if certs == nil {
		slog.Warn("mtls_disabled", "component", "kvisior/main")
		return cfg, nil
	}
	client, err := mtls.NewSecureClient(certs)
	if err != nil {
		return cfg, fmt.Errorf("mtls client: %w", err)
	}
	serverCfg, err := mtls.ServerConfig(certs)
	if err != nil {
		return cfg, fmt.Errorf("grpc tls config: %w", err)
	}
	cfg.scheme = "https"
	cfg.transport = client.Transport
	cfg.grpcCreds = credentials.NewTLS(serverCfg)
	slog.Info("mtls_static", "component", "kvisior/main")
	return cfg, nil
}
