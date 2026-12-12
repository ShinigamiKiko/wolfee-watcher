package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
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

func TestAcceptedSampleRequiresSuccessfulResponseAndSampledDigest(t *testing.T) {
	var logs bytes.Buffer
	writer := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(writer)
	first := "000" + strings.Repeat("a", 61)
	second := "000" + strings.Repeat("b", 61)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, id := range []string{first, second, first[:63], "000" + strings.Repeat("z", 61), strings.Repeat("a", 64)} {
			w.Header().Add("X-Tracee-Sample", id)
		}
		if r.URL.Path == "/reject" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	for _, path := range []string{"/reject", "/ok"} {
		if _, err := sendRelayBatch(context.Background(), srv.Client(), srv.URL+path, []byte("[]"), false); err != nil {
			t.Fatal(err)
		}
	}
	out := logs.String()
	if strings.Count(out, "tracee_delivery_sample") != 2 || !strings.Contains(out, "stage=accepted event_id="+first) || !strings.Contains(out, "stage=accepted event_id="+second) {
		t.Fatalf("unexpected sample logs: %s", out)
	}
}
