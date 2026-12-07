package central

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStreamLogTimeoutAppliesOnlyToHeaders(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pod") == "slow-headers" {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "done")
	}))
	defer srv.Close()
	t.Setenv("KVISIOR_URL", srv.URL)
	client := New()
	transport := client.hc.Transport.(*http.Transport)
	if transport.ResponseHeaderTimeout <= 0 {
		t.Fatal("missing response header timeout")
	}
	transport.ResponseHeaderTimeout = 75 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	body, _, err := client.StreamLogs(ctx, "ns", "slow-body", "", 60)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	defer body.Close()
	// This request times out while the first stream's body remains open.
	_, _, err = client.StreamLogs(ctx, "ns", "slow-headers", "", 60)
	close(release)
	if err == nil || ctx.Err() != nil {
		t.Fatalf("header deadline was not applied: %v", err)
	}
	raw, err := io.ReadAll(body)
	if err != nil || string(raw) != "done" {
		t.Fatalf("long-lived body: %q, %v", raw, err)
	}
}

func TestNonSuccessResponseRejected(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMultipleChoices)
		io.WriteString(w, "{}")
	}))
	defer s.Close()
	t.Setenv("KVISIOR_URL", s.URL)
	c := New()
	ctx := context.Background()
	_, _, logsErr := c.PullLogs(ctx, "ns", "p", "c", 1)
	body, _, streamErr := c.StreamLogs(ctx, "ns", "p", "c", 1)
	if body != nil {
		body.Close()
	}
	pushErr := c.PushSnapshotCache(ctx, []byte{1}, "etag")
	_, _, cacheErr := c.PullSnapshotCache(ctx)
	if logsErr == nil || streamErr == nil || pushErr == nil || cacheErr == nil {
		t.Fatalf("errors: %v %v %v %v", logsErr, streamErr, pushErr, cacheErr)
	}
}
