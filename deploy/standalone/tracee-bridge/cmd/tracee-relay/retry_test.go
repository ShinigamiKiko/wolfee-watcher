package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRedirectKeepsBatchForRetry(t *testing.T) {
	var maintenance atomic.Int32
	var retry atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/maintenance" {
			maintenance.Add(1)
			return
		}
		if r.Method != "POST" {
			t.Errorf("ingest method %s", r.Method)
		}
		if !retry.Load() {
			http.Redirect(w, r, "/maintenance", http.StatusFound)
		}
	}))
	defer srv.Close()
	client := newDeliveryClient()
	defer client.CloseIdleConnections()
	batch := []json.RawMessage{json.RawMessage(`{"eventName":"execve"}`)}
	if deliverBatch(context.Background(), client, srv.URL, batch, nil) || maintenance.Load() != 0 {
		t.Fatal("accepted redirect or followed it")
	}
	retry.Store(true)
	if !deliverBatch(context.Background(), client, srv.URL, batch, nil) {
		t.Fatal("direct ACK did not clear retry")
	}
}

func TestCaptureShutdownWhileStorageFails(t *testing.T) {
	diskErr := errors.New("disk full")
	for _, line := range []string{"{}", "invalid"} {
		t.Run(line, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			attempts := 0
			fail := func() error { attempts++; cancel(); return diskErr }
			err := captureWithQuarantine(ctx, strings.NewReader(line), func([]json.RawMessage) error { return fail() }, func([]byte, string) error { return fail() })
			if attempts != 1 || !errors.Is(err, diskErr) {
				t.Fatalf("writes=%d error=%v", attempts, err)
			}
		})
	}
}
