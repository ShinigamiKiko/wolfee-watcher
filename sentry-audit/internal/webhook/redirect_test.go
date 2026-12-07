package webhook

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestLogForwarderRejectsRedirect(t *testing.T) {
	var followed atomic.Bool
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Store(true) }))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	f := NewLogForwarder(origin.URL, "dummy", nil)
	defer f.Close()
	if err := f.Reachable(context.Background()); err == nil {
		t.Fatal("redirect acknowledged")
	}
	if err := f.Send(context.Background(), []json.RawMessage{json.RawMessage(`{}`)}); err == nil || err == ErrPermanent {
		t.Fatal("redirect should retain the batch")
	}
	if followed.Load() {
		t.Fatal("unexpected second request")
	}
}
