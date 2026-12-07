package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTerminalOriginAndPeer(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://edge.example/v1/forensics/terminal/stream", nil)
	for origin, want := range map[string]bool{"https://edge.example": true, "https://other.example": false, "null": false, "http://edge.example": false, "https://user@edge.example": false, "": false} {
		r.Header.Set("Origin", origin)
		if terminalOrigin(r) != want {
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
