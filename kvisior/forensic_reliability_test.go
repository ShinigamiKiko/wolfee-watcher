package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/kafka"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func TestHealthUnavailableStore(t *testing.T) {
	t.Setenv("POSTGRES_DSN", "")
	w := httptest.NewRecorder()
	healthHandler(store.FromPool(nil), nil, nil, nil)(w, httptest.NewRequest("GET", "/health", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable store: %d %s", w.Code, w.Body)
	}
}

func TestRuntimeRequiredForEdgeHealth(t *testing.T) {
	t.Setenv("POSTGRES_DSN", "")
	w := httptest.NewRecorder()
	healthHandler(nil, nil, nil, map[string]*kafka.Consumer{"demo": {}})(w, httptest.NewRequest("GET", "/health", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable runtime: %s", w.Body)
	}
}
func TestSummaryErrorDoesNotMasqueradeAsSuccess(t *testing.T) {
	c := forensicSummaryCache{entries: map[string]*forensicSummaryEntry{"test": {value: &forensicSummary{}, expires: time.Now().Add(time.Minute), err: errors.New("query failed")}}}
	if summary, err := c.get(context.Background(), "test", nil); err == nil || summary != nil {
		t.Fatal("expired summary survived query failure")
	}
}
func TestForensicContainerIDs(t *testing.T) {
	first, rest := podContainers(url.Values{"container_id": {"containerd://a"}, "container_ids": {"a,b,b, c "}})
	if first != "a" || !reflect.DeepEqual(rest, []string{"b", "c"}) {
		t.Fatal(first, rest)
	}
}
