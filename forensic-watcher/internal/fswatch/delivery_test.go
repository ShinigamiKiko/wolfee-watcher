package fswatch

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestRestoreRetriesUnavailableCentral(t *testing.T) {
	var calls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"watches": []ActiveWatch{}})
	}))
	defer api.Close()
	w := New("node", "", &CentralClient{base: api.URL, hc: api.Client()}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	w.RestoreWatches(ctx)
	if calls.Load() != 2 || ctx.Err() != nil {
		t.Fatalf("calls=%d, error=%v", calls.Load(), ctx.Err())
	}
}

func TestFinalBatchSurvivesRemovedUpperdir(t *testing.T) {
	var available atomic.Bool
	delivered := make(chan []FileEntry, 1)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !available.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		var payload struct{ Entries []FileEntry }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		delivered <- payload.Entries
	}))
	defer api.Close()
	w := New("node", "", &CentralClient{base: api.URL, hc: api.Client()}, nil)
	dir := t.TempDir()
	writeFile(t, dir, "evidence", "captured")
	s := &watchState{ns: "ns", pod: "pod", containerID: "original", upperDir: dir}
	w.finalDiff(context.Background(), s)
	if len(w.final["ns/pod"]) != 1 {
		t.Fatal("failed final events lost")
	}
	if err := os.Remove(filepath.Join(dir, "evidence")); err != nil {
		t.Fatal(err)
	}
	available.Store(true)
	w.pollAll(context.Background())
	var got []FileEntry
	select {
	case got = <-delivered:
	default:
		t.Fatal("final events were not delivered")
	}
	if len(w.final) != 0 || len(got) != 1 || got[0].Path != "/evidence" || got[0].ContainerID != "original" {
		t.Fatal(got)
	}
}

func TestExistingWatchRetriesRegistration(t *testing.T) {
	var calls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("source") != "manual" {
			t.Error("wrong source")
		}
		if calls.Add(1) == 1 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	}))
	defer api.Close()
	w := New("node", "", &CentralClient{base: api.URL, hc: api.Client()}, nil)
	w.watches["ns/pod"] = &watchState{ns: "ns", pod: "pod", source: "manual", registerPending: true}
	if err := w.StartWatch(context.Background(), "ns", "pod", ""); err == nil {
		t.Fatal("registration failure hidden")
	}
	for range 2 {
		if err := w.StartWatch(context.Background(), "ns", "pod", ""); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}
