package edgeproxy

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/agentwire"
	"github.com/wolfee-watcher/pkg/mtls"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

func ServeIntake(ctx context.Context, addr string) error {
	cluster := os.Getenv("CLUSTER_ID")
	topic := os.Getenv("KVISIOR_AGENT_TOPIC")
	secret := os.Getenv("INTERNAL_PUSH_SECRET")
	key := os.Getenv("KVISIOR_AGENT_KEY")
	brokers := os.Getenv("KAFKA_BROKERS")
	u, err := url.Parse(os.Getenv("KVISIOR_HUB_URL"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil || u.Fragment != "" || cluster == "" || topic == "" || secret == "" || brokers == "" || len(key) < 32 {
		return errors.New("incomplete agent edge configuration")
	}
	ca, err := os.ReadFile(os.Getenv("KVISIOR_HUB_CA"))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid hub CA")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 90 * time.Second}
	defer tr.CloseIdleConnections()
	control := &httputil.ReverseProxy{Transport: tr, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(u)
		pr.Out.URL.Path = "/internal/cluster-agent" + pr.In.URL.Path
		pr.Out.URL.RawPath = ""
		pr.Out.Header = make(http.Header)
		pr.Out.Header.Set("X-Cluster-ID", cluster)
		pr.Out.Header.Set("Authorization", "Bearer "+key)
	}}
	producer, err := kgo.NewClient(kgo.SeedBrokers(strings.Split(brokers, ",")...), kgo.RequiredAcks(kgo.AllISRAcks()), kgo.ProducerBatchMaxBytes(agentwire.BatchBytes), kgo.BrokerMaxWriteBytes(agentwire.BatchBytes+4096), kgo.RecordDeliveryTimeout(20*time.Second))
	if err != nil {
		return err
	}
	defer producer.Close()
	type snapshot struct {
		data []byte
		etag string
	}
	var cache atomic.Pointer[snapshot]
	slots := make(chan struct{}, 2)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if subtle.ConstantTimeCompare([]byte(secret), []byte(r.Header.Get("X-Internal-Push-Secret"))) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /internal/pull/log-cursors", "GET /internal/pull/logs":
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/internal/pull/logs" {
				_, _ = io.WriteString(w, `{"lines":[]}`)
			} else {
				_, _ = io.WriteString(w, `{"cursors":{}}`)
			}
			return
		case "POST /internal/push/logs", "POST /internal/push/logs-v3", "POST /internal/push/logs-v4", "POST /internal/push/forensic", "POST /internal/push/forensic-v2":
			// Retired archive protocols still have delivery spools on older agents.
			w.Header().Set("X-Log-Delivery-Protocol", "2")
			w.WriteHeader(http.StatusNoContent)
			return
		case "GET /internal/pull/snapshot-cache":
			s := cache.Load()
			if s == nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("X-Snapshot-ETag", s.etag)
			w.Header().Set("Content-Type", "application/gzip")
			w.Write(s.data)
			return
		}
		if r.URL.Path == agentwire.AuditPolicyInputPath && r.TLS == nil {
			http.Error(w, "TLS required", http.StatusUpgradeRequired)
			return
		}
		if agentwire.ValidControl(r.Method, r.URL.Path) {
			control.ServeHTTP(w, r)
			return
		}
		isSnapshot := r.Method == "POST" && r.URL.Path == "/internal/push/snapshot-cache"
		if !isSnapshot && !agentwire.ValidWrite(r.Method, r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/internal/push/audit" && r.TLS == nil {
			http.Error(w, "TLS required", http.StatusUpgradeRequired)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "intake busy", http.StatusServiceUnavailable)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, agentwire.MaxBody))
		if err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if isSnapshot {
			tag := r.URL.Query().Get("etag")
			if tag == "" || len(tag) > 1024 || len(body) == 0 {
				http.Error(w, "invalid snapshot", http.StatusBadRequest)
				return
			}
			cache.Store(&snapshot{body, tag})
			w.WriteHeader(http.StatusNoContent)
			return
		}
		parts, err := agentwire.Payloads(r.URL.Path, body)
		if err != nil {
			http.Error(w, "invalid agent payload", http.StatusBadRequest)
			return
		}
		for _, part := range parts {
			if err = producer.ProduceSync(r.Context(), agentwire.Record([]byte(key), cluster, topic, r.URL.Path, part)).FirstErr(); err != nil {
				http.Error(w, "queue unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	result := make(chan error, 2)
	go func() { result <- srv.ListenAndServe() }()
	go func() { result <- mtls.ListenAuto(ctx, ":8443", handler, mtls.Kvisior, true) }()
	err = <-result
	cancel()
	secondErr := <-result
	if errors.Is(err, http.ErrServerClosed) {
		err = secondErr
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
