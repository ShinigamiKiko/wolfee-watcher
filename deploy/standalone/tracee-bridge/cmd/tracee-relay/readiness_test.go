package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTraceeReadiness(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   int
	}{
		{"healthy", 200, "OK", 200},
		{"heartbeat missing", 200, "NOT OK", 503},
		{"prefix", 200, "OK but stale", 503},
		{"empty", 200, "", 503},
		{"upstream failed", 500, "OK", 503},
		{"redirect", 302, "OK", 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirect" {
					io.WriteString(w, "OK")
					return
				}
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer source.Close()
			probe := traceeReadiness(source.URL + "/healthz")
			w := httptest.NewRecorder()
			probe.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d", w.Code, tc.want)
			}
		})
	}
}

func TestTraceeReadinessUnavailable(t *testing.T) {
	source := httptest.NewServer(http.NotFoundHandler())
	source.Close()
	w := httptest.NewRecorder()
	traceeReadiness(source.URL).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d", w.Code)
	}
}

func TestTraceeReadinessTimeout(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(4 * time.Second):
			io.WriteString(w, "OK")
		}
	}))
	defer source.Close()
	w := httptest.NewRecorder()
	traceeReadiness(source.URL).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d", w.Code)
	}
}
