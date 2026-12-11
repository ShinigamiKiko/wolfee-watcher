package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/agentwire"
	"github.com/wolfee-watcher/kvisior/internal/auditdelivery"
	"github.com/wolfee-watcher/kvisior/internal/auth"
	"github.com/wolfee-watcher/kvisior/internal/blockpolicy"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
)

func serveFederatedProxy(ctx context.Context, addr string, backend backendTLS) error {
	for _, env := range []string{"POSTGRES_DSN", "POSTGRES_CONTROL_DSN", "KVISIOR_CLUSTER_DATABASES", "KVISIOR_SOURCE_JOURNAL_DSN"} {
		if os.Getenv(env) != "" {
			return errors.New("database settings forbidden in federated proxy")
		}
	}
	id := clusterctx.Local()
	key := os.Getenv("KVISIOR_AUDIT_EDGE_KEY")
	topic := os.Getenv("KVISIOR_AGENT_TOPIC")
	brokers := os.Getenv("KAFKA_BROKERS")
	u, err := url.Parse(os.Getenv("KVISIOR_HUB_URL"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || len(key) < 32 || brokers == "" || topic == "" {
		return errors.New("incomplete federated proxy config")
	}
	ca, err := os.ReadFile(os.Getenv("KVISIOR_HUB_CA"))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("empty hub CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, ResponseHeaderTimeout: 15 * time.Second}
	defer transport.CloseIdleConnections()
	control := &httputil.ReverseProxy{Transport: transport, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(u)
		pr.Out.URL.Path = "/internal/cluster-agent" + pr.In.URL.Path
		pr.Out.URL.RawPath = ""
		pr.Out.Header = make(http.Header)
		pr.Out.Header.Set(clusterctx.Header, id)
		pr.Out.Header.Set("Authorization", "Bearer "+key)
		pr.Out.Header.Set("Content-Type", "application/json")
	}}
	producer, err := kgo.NewClient(kgo.SeedBrokers(strings.Split(brokers, ",")...), kgo.ProducerBatchMaxBytes(auditdelivery.MaxAuditBody+8192), kgo.RequiredAcks(kgo.AllISRAcks()), kgo.RecordDeliveryTimeout(15*time.Second))
	if err != nil {
		return err
	}
	defer producer.Close()
	identity, err := newReaderVerifier()
	if err != nil {
		return err
	}
	if identity.client == nil || identity.cluster != id || identity.namespace == "" {
		return errors.New("local TokenReview identity required")
	}
	reader := auditReaderSecret()
	secret := os.Getenv("INTERNAL_PUSH_SECRET")
	if reader == "" || secret == "" || os.Getenv("KVISIOR_FEDERATION_TOKEN") == "" {
		return errors.New("missing federation credentials")
	}
	discovery := &auditReaderVerifier{discovery: true, client: identity.client, namespace: identity.namespace, cluster: id, cache: make(map[[32]byte]time.Time)}
	m := http.NewServeMux()
	m.HandleFunc("POST "+agentwire.AuditLogPath, identity.protect(reader, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, auditdelivery.MaxAuditBody))
		if err != nil {
			http.Error(w, "invalid audit batch", http.StatusRequestEntityTooLarge)
			return
		}
		var body struct {
			Records []json.RawMessage `json:"records"`
		}
		if json.Unmarshal(raw, &body) != nil || body.Records == nil || len(body.Records) > 512 {
			http.Error(w, "invalid audit records", http.StatusBadRequest)
			return
		}
		if err := producer.ProduceSync(r.Context(), agentwire.Record([]byte(key), id, topic, agentwire.AuditLogPath, raw)).FirstErr(); err != nil {
			http.Error(w, "queue unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	m.HandleFunc("POST /internal/push/audit-log-status", identity.protect(reader, control.ServeHTTP))
	m.HandleFunc("POST /internal/push/audit-log-nodes", discovery.protect(secret, control.ServeHTTP))
	for _, path := range []string{"/internal/pull/audit-delivery", "/internal/pull/audit-log-config"} {
		m.HandleFunc("GET "+path, readerOrPush(secret, reader, control.ServeHTTP))
	}
	fed := newFederation(nil)
	mgr := auth.New(nil, true)
	delegated := func(next http.Handler) http.Handler {
		guarded := fed.requireAuth(mgr)(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || !fed.trusted(r) || clusterctx.ForRead(r) != id {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			guarded.ServeHTTP(w, r)
		})
	}
	registerBackendProxies(m, backend.scheme, backend.transport, delegated, fed, nil)
	policy := delegated(mutationsRequireAdmin(blockpolicy.InCluster()))
	m.Handle(blockpolicy.Path, policy)
	m.Handle(blockpolicy.Path+"/", policy)
	drain := registerPodTerminal(ctx, m, mgr, fed)
	defer drain()
	m.HandleFunc("GET /health", healthHandler(nil, nil))
	return serve(ctx, addr, m)
}
