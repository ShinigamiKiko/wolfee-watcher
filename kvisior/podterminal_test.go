package main

import (
	"context"
	"errors"
	"github.com/gorilla/websocket"
	"github.com/wolfee-watcher/kvisior/internal/accounts"
	"github.com/wolfee-watcher/kvisior/internal/auth"
	"github.com/wolfee-watcher/kvisior/internal/podterminal"
	"strings"

	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTerminalOriginAndPeer(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://edge.example/v1/forensics/terminal/stream", nil)
	for origin, want := range map[string]bool{"https://edge.example": true, "https://other.example": false, "null": false, "http://edge.example": false, "https://user@edge.example": false, "": false} {
		r.Header.Set("Origin", origin)
		if podterminal.BrowserOrigin(r) != want {
			t.Errorf("origin %q", origin)
		}
	}
	for _, p := range []terminalPeer{{"http://edge", "abcdefghijklmnopqrstuvwxyz0123456789"}, {"https://edge", "short"}, {"https://user@edge", "abcdefghijklmnopqrstuvwxyz0123456789"}, {"https://edge/other", "abcdefghijklmnopqrstuvwxyz0123456789"}} {
		if _, ok := terminalEndpoint(p); ok {
			t.Errorf("peer accepted: %s", p.URL)
		}
	}
}
func TestTerminalRejectsSpoofedActor(t *testing.T) {
	g := &terminalGateway{root: context.Background()}
	r := httptest.NewRequest("GET", "https://hub.example/v1/forensics/terminal/access?cluster=default", nil)
	r.Header.Set("X-Acting-Role", "admin")
	r.Header.Set(terminalActor, "admin")
	r.Header.Set(federationTokenHeader, "ordinary-token")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal(w.Code)
	}
	r.Header.Set(terminalKey, "unknown")
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal(w.Code)
	}
}

type terminalAuthStore struct {
	auth.Store
	role    string
	revoked chan struct{}
}

func (s *terminalAuthStore) LookupSession(_ context.Context, id string) (accounts.User, error) {
	select {
	case <-s.revoked:
		return accounts.User{}, errors.New("revoked")
	default:
	}
	if id != "test-browser" {
		return accounts.User{}, errors.New("invalid session")
	}
	return accounts.User{Username: "alice", EffectiveRole: s.role, TerminalSubject: strings.Repeat("a", 64)}, nil
}

func TestTerminalRequiresCurrentBrowserAdmin(t *testing.T) {
	store := &terminalAuthStore{role: "admin"}
	g := terminalGateway{auth: auth.New(store, true)}
	r := httptest.NewRequest(http.MethodGet, "https://hub.example", nil)
	r.AddCookie(&http.Cookie{Name: auth.CookieName, Value: "test-browser"})
	if g.browserActor(r) != strings.Repeat("a", 64) {
		t.Fatal("valid session denied")
	}
	store.role = "viewer"
	if g.browserActor(r) != "" {
		t.Fatal("revoked role remained cached")
	}
	store.role = "admin"
	r.Header.Set("Authorization", "Bearer another-credential")
	if g.browserActor(r) != "" {
		t.Fatal("mixed credentials accepted")
	}
}

func TestTerminalProxyUpgradeIsolatesCredentials(t *testing.T) {
	seen := make(chan http.Header, 1)
	const protocol = "wolfee.terminal.v1"
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		u := websocket.Upgrader{Subprotocols: []string{protocol}}
		ws, err := u.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		_ = ws.WriteMessage(websocket.TextMessage, []byte("upgraded"))
	}))
	defer upstream.Close()
	peer := terminalPeer{upstream.URL, strings.Repeat("x", 32)}
	target, _ := terminalEndpoint(peer)
	g := terminalGateway{transport: upstream.Client().Transport}
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.proxyToPeer(w, r, target, peer.Key, "alice") }))
	defer hub.Close()
	headers := http.Header{}
	headers.Set("Cookie", "test=private")
	headers.Set("Authorization", "Bearer private")
	headers.Set(terminalActor, "wrong")
	headers.Set("Origin", "https://hub.example")
	headers.Set(federationTokenHeader, "ordinary")
	d := websocket.Dialer{Subprotocols: []string{protocol}}
	ws, res, err := d.Dial("ws"+strings.TrimPrefix(hub.URL, "http")+podterminal.Path+"/stream", headers)
	if res != nil {
		defer res.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	_, msg, err := ws.ReadMessage()
	if err != nil || string(msg) != "upgraded" {
		t.Fatalf("upgrade: %s %v", msg, err)
	}
	got := <-seen
	if got.Get(terminalActor) != "alice" || got.Get(terminalKey) != peer.Key {
		t.Fatal("delegation headers missing")
	}
	for _, name := range []string{"Cookie", "Authorization", "Origin", federationTokenHeader} {
		if got.Get(name) != "" {
			t.Fatalf("forwarded %s", name)
		}
	}
}

func TestTerminalClusterAvailabilityFailsClosed(t *testing.T) {
	g := terminalGateway{}
	if g.clusterEnabled(context.Background(), "example") {
		t.Fatal("missing registry allowed")
	}
	for _, test := range []struct {
		enabled bool
		err     error
		want    bool
	}{{true, nil, true}, {false, nil, false}, {true, errors.New("offline"), false}} {
		g.lookupCluster = func(context.Context, string) (string, bool, error) {
			return "https://untrusted.invalid", test.enabled, test.err
		}
		if g.clusterEnabled(context.Background(), "example") != test.want {
			t.Fatal("unexpected availability", test)
		}
	}
}

func TestRevokedBrowserSessionClosesHubUpgrade(t *testing.T) {
	const protocol = "wolfee.terminal.v1"
	const key = "dedicated-test-key-000000000000000000"
	upstreamClosed := make(chan struct{})
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(terminalKey) != key || r.Header.Get(terminalActor) != strings.Repeat("a", 64) || r.Header.Get("Cookie") != "" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		u := websocket.Upgrader{Subprotocols: []string{protocol}}
		ws, err := u.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer close(upstreamClosed)
		defer ws.Close()
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer edge.Close()
	store := &terminalAuthStore{role: "admin", revoked: make(chan struct{})}
	g := terminalGateway{hub: true, root: context.Background(), auth: auth.New(store, true), transport: edge.Client().Transport, peers: map[string]terminalPeer{"team": {edge.URL, key}}, lookupCluster: func(context.Context, string) (string, bool, error) { return "", true, nil }}
	hub := httptest.NewServer(&g)
	defer hub.Close()
	header := http.Header{}
	header.Set("Cookie", auth.CookieName+"=test-browser")
	header.Set("Origin", "https://other.invalid")
	d := websocket.Dialer{Subprotocols: []string{protocol}}
	url := "ws" + strings.TrimPrefix(hub.URL, "http") + podterminal.Path + "/stream?cluster=team"
	if conn, resp, err := d.Dial(url, header); err == nil {
		conn.Close()
		t.Fatal("cross-origin upgrade")
	} else if resp == nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatal(resp.StatusCode)
		}
	}
	header.Set("Origin", "https"+strings.TrimPrefix(hub.URL, "http"))
	ws, resp, err := d.Dial(url, header)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	close(store.revoked)
	ws.SetReadDeadline(time.Now().Add(25 * time.Second))
	_, _, err = ws.ReadMessage()
	if err == nil {
		t.Fatal("stream still connected")
	}
	select {
	case <-upstreamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("edge upgrade still attached")
	}
}
