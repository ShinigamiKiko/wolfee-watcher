package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/auth"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/podterminal"
)

// Terminal delegation uses a separate per-edge key and a pinned HTTPS endpoint.
// Ordinary federation credentials never authorize interactive exec.
const terminalActor = "X-Wolfee-Terminal-Actor"

var terminalSubject = regexp.MustCompile(`^[a-f0-9]{64}$`)

const terminalKey = "X-Wolfee-Terminal-Key"

type terminalPeer struct {
	URL string
	Key string
}
type terminalGateway struct {
	hub           bool
	root          context.Context
	auth          *auth.Manager
	transport     http.RoundTripper
	peers         map[string]terminalPeer
	key           string
	local         *podterminal.Service
	lookupCluster func(context.Context, string) (string, bool, error)
}

func registerPodTerminal(ctx context.Context, mux *http.ServeMux, mgr *auth.Manager, fed *federation) func() {
	g := &terminalGateway{hub: clusterctx.Hub(), root: ctx, auth: mgr, transport: fed.transport, local: podterminal.InCluster(),
		key: os.Getenv("KVISIOR_TERMINAL_EDGE_KEY")}
	if fed.st != nil {
		g.lookupCluster = fed.st.ClusterEndpoint
	}
	if raw := os.Getenv("KVISIOR_TERMINAL_PEERS"); raw != "" && clusterctx.Hub() {
		peers := map[string]terminalPeer{}
		if err := json.Unmarshal([]byte(raw), &peers); err != nil {
			slog.Error("terminal_invalid_peer_config")
		} else {
			for cluster, peer := range peers {
				if _, ok := terminalEndpoint(peer); !ok {
					slog.Error("terminal_invalid_peer", "cluster", cluster)
					delete(peers, cluster)
				}
			}
			g.peers = peers
		}
	}
	mux.Handle("GET "+podterminal.Path+"/access", g)
	mux.Handle("GET "+podterminal.Path+"/stream", g)
	return func() {
		if g.local == nil {
			return
		}
		timeout, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		if err := g.local.Drain(timeout); err != nil {
			slog.Warn("pod_terminal_shutdown_timed_out")
		}
	}
}

func terminalEndpoint(p terminalPeer) (*url.URL, bool) {
	u, err := url.Parse(p.URL)
	return u, err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == "" && len(p.Key) >= 32
}

func (g *terminalGateway) clusterEnabled(ctx context.Context, cluster string) bool {
	if g.lookupCluster == nil {
		return false
	}
	// The registry controls availability. Only the operator-pinned URL is dialed.
	check, done := context.WithTimeout(ctx, 3*time.Second)
	defer done()
	_, enabled, err := g.lookupCluster(check, cluster)
	return err == nil && enabled
}

func (g *terminalGateway) browserActor(r *http.Request) string {
	cookie, err := r.Cookie(auth.CookieName)
	if err != nil || cookie.Value == "" || r.Header.Get("Authorization") != "" {
		return ""
	}
	u, err := g.auth.LookupBrowserSession(r.Context(), cookie.Value)
	if err == nil && u.EffectiveRole == "admin" && terminalSubject.MatchString(u.TerminalSubject) {
		return u.TerminalSubject
	}
	return ""
}

func (g *terminalGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	stream := r.URL.Path == podterminal.Path+"/stream"
	cluster := r.URL.Query().Get("cluster")
	if cluster == "" || cluster != clusterctx.ForRead(r) {
		http.Error(w, "select a cluster", http.StatusBadRequest)
		return
	}
	var actor string
	delegated := r.Header.Get(terminalKey) != ""
	if delegated {
		if g.hub || r.TLS == nil || cluster != clusterctx.Local() || len(g.key) < 32 || subtle.ConstantTimeCompare([]byte(g.key), []byte(r.Header.Get(terminalKey))) != 1 {
			http.Error(w, "terminal delegation denied", http.StatusForbidden)
			return
		}
		if subject := r.Header.Get(terminalActor); terminalSubject.MatchString(subject) {
			actor = "hub:" + subject
		}
	} else {
		if stream && !podterminal.BrowserOrigin(r) {
			http.Error(w, "secure same-origin session required", http.StatusForbidden)
			return
		}
		actor = g.browserActor(r)
	}
	if actor == "" {
		http.Error(w, "administrator session required", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	stop := context.AfterFunc(g.root, cancel)
	defer stop()
	hub := g.hub
	if hub && !g.clusterEnabled(ctx, cluster) {
		terminalUnavailable(w, stream)
		return
	}
	if stream && !delegated {
		browserSubject := actor
		// Resolve the original browser session again even on a long-lived upgrade.
		go func() {
			tick := time.NewTicker(15 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					check, finish := context.WithTimeout(ctx, 4*time.Second)
					valid := g.browserActor(r.WithContext(check)) == browserSubject && (!hub || g.clusterEnabled(check, cluster))
					finish()
					if !valid {
						cancel()
						return
					}
				}
			}
		}()
	}
	if hub {
		peer := g.peers[cluster]
		target, ok := terminalEndpoint(peer)
		if !ok {
			terminalUnavailable(w, stream)
			return
		}
		g.proxyToPeer(w, r.WithContext(ctx), target, peer.Key, actor)
		return
	}
	if !delegated {
		actor = "edge:" + actor
	}
	if cluster != clusterctx.Local() || g.local == nil || !g.local.Allowed(actor, r.URL.Query().Get("ns")) {
		terminalUnavailable(w, stream)
		return
	}
	if !stream {
		g.local.Containers(w, r.WithContext(ctx), actor)
		return
	}
	g.local.Open(w, r.WithContext(ctx), actor, delegated)
}

func (g *terminalGateway) proxyToPeer(w http.ResponseWriter, r *http.Request, target *url.URL, key, actor string) {
	proxy := httputil.ReverseProxy{Transport: g.transport, ModifyResponse: func(resp *http.Response) error {
		// Only the hub may set cookies, redirects or document headers for its origin.
		headers := make(http.Header)
		headers.Set("Cache-Control", "no-store")
		headers.Set("X-Content-Type-Options", "nosniff")
		if resp.StatusCode == http.StatusSwitchingProtocols {
			if r.URL.Path != podterminal.Path+"/stream" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
				!strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
				resp.Header.Get("Sec-WebSocket-Protocol") != "wolfee.terminal.v1" {
				return fmt.Errorf("invalid terminal upgrade")
			}
			headers.Set("Connection", "Upgrade")
			headers.Set("Upgrade", "websocket")
			for _, key := range []string{"Sec-WebSocket-Accept", "Sec-WebSocket-Protocol"} {
				headers.Set(key, resp.Header.Get(key))
			}
			resp.Header = headers
			return nil
		}
		defer resp.Body.Close()
		var body []byte
		if resp.StatusCode == http.StatusOK && r.URL.Path == podterminal.Path+"/access" {
			var access struct {
				Allowed    bool `json:"allowed"`
				Containers []struct {
					Name  string `json:"name"`
					ID    string `json:"id"`
					Image string `json:"image"`
				} `json:"containers,omitempty"`
			}
			raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
			if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &access) != nil {
				return fmt.Errorf("invalid terminal access response")
			}
			body, err = json.Marshal(access)
			if err != nil {
				return err
			}
			headers.Set("Content-Type", "application/json")
		} else {
			if resp.StatusCode < 400 || resp.StatusCode > 599 {
				resp.StatusCode = http.StatusBadGateway
			}
			body = []byte(http.StatusText(resp.StatusCode))
			headers.Set("Content-Type", "text/plain; charset=utf-8")
		}
		resp.Header = headers
		resp.Trailer = nil
		resp.ContentLength = int64(len(body))
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return nil
	}, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		pr.Out.Host = target.Host
		// Forward only upgrade negotiation; never forward browser credentials or acting headers.
		headers := make(http.Header)
		for _, name := range []string{"Connection", "Upgrade", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol"} {
			for _, v := range pr.Out.Header.Values(name) {
				headers.Add(name, v)
			}
		}
		headers.Set(terminalKey, key)
		headers.Set(terminalActor, actor)
		pr.Out.Header = headers
	}}
	proxy.ServeHTTP(terminalResponseWriter{w}, r)
}

// ReverseProxy forwards informational responses before ModifyResponse.
type terminalResponseWriter struct{ http.ResponseWriter }

func (w terminalResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w terminalResponseWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 {
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func terminalUnavailable(w http.ResponseWriter, stream bool) {
	if stream {
		http.Error(w, "terminal access is not granted", http.StatusForbidden)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"allowed": false})
}
