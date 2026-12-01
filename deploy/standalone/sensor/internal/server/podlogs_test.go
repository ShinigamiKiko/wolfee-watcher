package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wolfee-watcher/sensor/internal/central"
	"github.com/wolfee-watcher/sensor/internal/logstore"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func newLogTestClient(t *testing.T, host string) kubernetes.Interface {
	t.Helper()
	client, err := kubernetes.NewForConfig(&rest.Config{Host: host})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestHandlePodLogsAlwaysUsesKubernetes(t *testing.T) {
	var storedCalls atomic.Int64
	stored := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		storedCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"lines":[{"timestamp":"2026-01-01T00:00:00Z","log":"stored"}]}`))
	}))
	defer stored.Close()
	t.Setenv("KVISIOR_URL", stored.URL)

	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/prod/pods/demo/log" {
			t.Errorf("Kubernetes log path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte("live-line\n"))
	}))
	defer kube.Close()

	client := newLogTestClient(t, kube.URL)
	s := &Server{client: client, ls: logstore.New(central.New(), client)}
	req := httptest.NewRequest(http.MethodGet, "/api/pods/prod/demo/logs?sinceSeconds=3600&container=app", nil)
	rec := httptest.NewRecorder()
	s.handlePodLogs(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Source string `json:"source"`
		Logs   string `json:"logs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Source != "kubelet" || body.Logs != "live-line\n" {
		t.Fatalf("response = %+v, want live Kubernetes logs", body)
	}
	if storedCalls.Load() != 0 {
		t.Fatalf("persistent log store received %d requests", storedCalls.Load())
	}
}

func TestHandlePodLogsLiveRequestIsBounded(t *testing.T) {
	queryCh := make(chan url.Values, 1)
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queryCh <- r.URL.Query()
		_, _ = w.Write([]byte("live\n"))
	}))
	defer kube.Close()

	s := &Server{client: newLogTestClient(t, kube.URL)}
	req := httptest.NewRequest(http.MethodGet, "/api/pods/prod/demo/logs?sinceSeconds=3600&previous=true", nil)
	rec := httptest.NewRecorder()
	s.handlePodLogs(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	q := <-queryCh
	if got := q.Get("tailLines"); got != "500" {
		t.Fatalf("tailLines = %q, want 500", got)
	}
	if got := q.Get("timestamps"); got != "true" {
		t.Fatalf("timestamps = %q, want true", got)
	}
	if got := q.Get("limitBytes"); got != strconv.Itoa(8<<20) {
		t.Fatalf("limitBytes = %q, want %d", got, 8<<20)
	}
	if got := q.Get("previous"); got != "true" {
		t.Fatalf("previous = %q, want true", got)
	}
}

func TestHandlePodLogsRejectsOversizedLiveResponse(t *testing.T) {
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", (8<<20)+1)))
	}))
	defer kube.Close()

	s := &Server{client: newLogTestClient(t, kube.URL)}
	req := httptest.NewRequest(http.MethodGet, "/api/pods/prod/demo/logs?tail=10", nil)
	rec := httptest.NewRecorder()
	s.handlePodLogs(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
}
