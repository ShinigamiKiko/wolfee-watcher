package watcher

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"strings"
	"testing"
)

func TestBroadcastLogsSSEOverflow(t *testing.T) {
	w := New(nil, "http://kvisior.test", "")
	w.fwd.client.Transport = watcherRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return watcherTestResponse(req, http.StatusOK, "application/json", io.NopCloser(strings.NewReader("{}"))), nil
	})
	defer w.Close()
	ch := w.Subscribe()
	defer w.Unsubscribe(ch)
	for i := 0; i < cap(ch); i++ {
		ch <- []byte("already queued")
	}

	var logs bytes.Buffer
	previousWriter := log.Writer()
	previousFlags := log.Flags()
	previousPrefix := log.Prefix()
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
		log.SetPrefix(previousPrefix)
	}()

	if err := w.broadcast([]byte(`{"event":"overflow"}`)); err != nil {
		t.Fatalf("broadcast returned an unexpected error: %v", err)
	}
	if !strings.Contains(strings.ToLower(logs.String()), "drop") {
		t.Fatalf("SSE queue overflow was not logged; log output: %q", logs.String())
	}
}
