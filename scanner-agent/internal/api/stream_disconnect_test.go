package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	internal "github.com/wolfee-watcher/scanner-agent/internal"
)

type disconnectedStream struct {
	http.ResponseWriter
	onWrite func()
}

func (w disconnectedStream) Write([]byte) (int, error) {
	w.onWrite()
	return 0, io.ErrClosedPipe
}

func TestStreamDisconnectDuringReplayReleasesWriters(t *testing.T) {
	s := &Server{
		results: map[string]*internal.ScanResult{"test": {Image: "test"}},
		subs:    make(map[chan internal.ScanEvent]struct{}),
	}
	attempts := 0
	w := disconnectedStream{httptest.NewRecorder(), func() {
		attempts++
		if !s.mu.TryLock() {
			t.Fatal("result lock held during network write")
		}
		s.mu.Unlock()
	}}
	s.handleStream(w, httptest.NewRequest("GET", "/stream", nil))
	if attempts != 1 || len(s.subs) != 0 || !s.mu.TryLock() {
		t.Fatal("disconnected stream left a reader or subscription behind")
	}
	s.mu.Unlock()
}
