package edgeproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
)

// ServeKafka exposes one fixed broker to the authenticated external hub.
func ServeKafka(ctx context.Context, address, broker, caFile, certFile, keyFile, hubName string) error {
	if hubName == "" {
		return fmt.Errorf("missing hub certificate name")
	}
	if host, port, err := net.SplitHostPort(broker); err != nil || host == "" || port == "" {
		return fmt.Errorf("invalid broker endpoint")
	}
	conf, err := serverTLS(caFile, certFile, keyFile, hubName)
	if err != nil {
		return err
	}
	listener, err := tls.Listen("tcp", address, conf)
	if err != nil {
		return err
	}
	defer listener.Close()
	return serveEdgeProxy(ctx, listener, broker)
}

func serverTLS(caFile, certFile, keyFile, hubName string) (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("invalid hub CA")
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		VerifyConnection: func(s tls.ConnectionState) error { return s.PeerCertificates[0].VerifyHostname(hubName) }}
	return conf, nil
}
