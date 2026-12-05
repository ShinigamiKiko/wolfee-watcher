package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/wolfee-watcher/sentry-audit/internal/logtail"
)

func auditReceiver(accept func([]logtail.Record) error) http.Handler {
	mux := http.NewServeMux()
	slots := make(chan struct{}, 2)
	mux.HandleFunc("POST /audit", func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "receiver busy", http.StatusServiceUnavailable)
			return
		}
		var list struct {
			APIVersion string            `json:"apiVersion"`
			Kind       string            `json:"kind"`
			Items      []json.RawMessage `json:"items"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20))
		if err := dec.Decode(&list); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "audit batch too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid audit batch", http.StatusBadRequest)
			return
		}
		if list.Kind != "EventList" || list.APIVersion != "audit.k8s.io/v1" || list.Items == nil || dec.Decode(new(json.RawMessage)) != io.EOF {
			http.Error(w, "expected one audit.k8s.io/v1 EventList", http.StatusBadRequest)
			return
		}
		var hits []logtail.Record
		filter := logtail.DefaultFilter()
		for _, raw := range list.Items {
			record, ok := filter.Parse(raw)
			if ok && len(record.PolicyHits) > 0 {
				if record.Event.AuditID == "" {
					http.Error(w, "missing auditID on policy hit", http.StatusBadRequest)
					return
				}
				hits = append(hits, record)
			}
		}
		if err := accept(hits); err != nil {
			slog.Error("block_policy_reserve_write_failed", "error", err)
			http.Error(w, "could not persist policy hits", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func auditServer(addr, certDir string, s *reserve) (*http.Server, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(certDir, "tls.crt"), filepath.Join(certDir, "tls.key"))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(certDir, "client-ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid audit webhook client CA")
	}
	return &http.Server{
		Addr: addr, Handler: auditReceiver(s.accept),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 20 * time.Second, IdleTimeout: 45 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool},
	}, nil
}
