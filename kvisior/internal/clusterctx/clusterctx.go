package clusterctx

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/wolfee-watcher/kvisior/internal/store"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

const (
	ClusterOUPrefix = "cluster:"

	Header      = "X-Cluster-ID"
	QueryParam  = "cluster"
	EnvLocal    = "KVISIOR_CLUSTER_ID"
	EnvMode     = "KVISIOR_MODE"
	EnvTrustHdr = "KVISIOR_TRUST_CLUSTER_HEADER"
)

type ctxKey struct{}

var (
	local     = store.DefaultCluster
	trustHdr  bool
	certFirst = true
	hub       bool
	mode      string
)

func Init() {
	trustHdr = strings.EqualFold(os.Getenv(EnvTrustHdr), "true") || os.Getenv(EnvTrustHdr) == "1" || strings.EqualFold(os.Getenv(EnvTrustHdr), "yes")
	mode = strings.ToLower(strings.TrimSpace(os.Getenv(EnvMode)))
	if mode == "hub" || mode == "ingest" || mode == "audit-worker" {
		hub = true
		local = ""
		slog.Info("hub_mode", "component", "kvisior/clusterctx")
		return
	}
	if v := strings.TrimSpace(os.Getenv(EnvLocal)); v != "" {
		if !store.ValidClusterID(v) {
			slog.Error("cluster_id_invalid", "component", "kvisior/clusterctx", "env", EnvLocal, "value", v,
				"reason", "lowercase alphanumeric and dashes, max 63 chars")
			os.Exit(1)
		}
		local = v
	}
	switch strings.ToLower(os.Getenv(EnvTrustHdr)) {
	case "1", "true", "yes":
		trustHdr = true
	}
	slog.Info("local_cluster_resolved", "component", "kvisior/clusterctx", "cluster", local, "trust_header", trustHdr, "cert_identity", certFirst)
}

func Local() string { return local }

func Hub() bool { return hub }

func Mode() string { return mode }

func FromPeerCert(r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", false
	}
	return clusterFromOUs(r.TLS.PeerCertificates[0].Subject.OrganizationalUnit)
}

func clusterFromOUs(ous []string) (string, bool) {
	for _, ou := range ous {
		if !strings.HasPrefix(ou, ClusterOUPrefix) {
			continue
		}
		id := strings.TrimSpace(strings.TrimPrefix(ou, ClusterOUPrefix))
		if store.ValidClusterID(id) {
			return id, true
		}
	}
	return "", false
}

type authenticatedAgent struct{}

func WithAuthenticatedAgent(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, authenticatedAgent{}, id)
}
func ForPush(r *http.Request) string {
	if id, ok := r.Context().Value(authenticatedAgent{}).(string); ok && store.ValidClusterID(id) {
		return id
	}
	if id, ok := FromPeerCert(r); ok {
		return id
	}
	if trustHdr {
		if id := strings.TrimSpace(r.Header.Get(Header)); id != "" && store.ValidClusterID(id) {
			return id
		}
	}
	return local
}

func ForRead(r *http.Request) string {
	if id := strings.TrimSpace(r.Header.Get(Header)); id != "" && store.ValidClusterID(id) {
		return id
	}
	if id := strings.TrimSpace(r.URL.Query().Get(QueryParam)); id != "" && store.ValidClusterID(id) {
		return id
	}
	return local
}

func With(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

func From(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKey{}).(string); ok && v != "" {
		return v
	}
	return local
}

func ForGRPC(ctx context.Context) string {
	pr, ok := peer.FromContext(ctx)
	if !ok || pr.AuthInfo == nil {
		return local
	}
	tlsInfo, ok := pr.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
		return local
	}
	if id, ok := clusterFromOUs(tlsInfo.State.PeerCertificates[0].Subject.OrganizationalUnit); ok {
		return id
	}
	return local
}
