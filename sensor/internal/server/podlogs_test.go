package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wolfee-watcher/sensor/internal/central"
	"github.com/wolfee-watcher/sensor/internal/logstore"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func TestKeepNewestWithinDropsOldestLines(t *testing.T) {
	var lines []logstore.LogLine
	for i := 0; i < 100; i++ {
		lines = append(lines, logstore.LogLine{Timestamp: "2026-10-10T08:00:00Z", Log: strings.Repeat("x", 100)})
	}
	lines[99].Log = "newest"
	kept, cut := keepNewestWithin(lines, 1000)
	if !cut || len(kept) == 0 || kept[len(kept)-1].Log != "newest" {
		t.Fatalf("kept=%d cut=%v last=%q", len(kept), cut, kept[len(kept)-1].Log)
	}
	if all, cut := keepNewestWithin(lines[:3], 1<<20); cut || len(all) != 3 {
		t.Fatalf("small input must be kept whole, got %d cut=%v", len(all), cut)
	}
}

func TestTailWithinCutsAtLineBoundary(t *testing.T) {
	raw := []byte("old line one\nold line two\nnew line\n")
	got, cut := tailWithin(raw, 15)
	if !cut || string(got) != "new line\n" {
		t.Fatalf("got %q cut=%v", got, cut)
	}
}

func TestRollingLogTail(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		limit int
		want  string
		cut   bool
	}{
		{"old\nnew\n", 4, "new\n", true}, {"abc", 8, "abc", false}, {"old\nnew\n", 5, "new\n", true},
		{strings.Repeat("1234567890\n", 2_000_000) + "latest\n", 7, "latest\n", true},
	} {
		got, cut, err := readLogTail(strings.NewReader(tc.raw), tc.limit)
		if err != nil || cut != tc.cut || string(got) != tc.want {
			t.Errorf("%d input bytes, limit %d: %q, %t, %v", len(tc.raw), tc.limit, got, cut, err)
		}
	}
}

func TestPreviousLogTailDefault(t *testing.T) {
	for _, previous := range []bool{false, true} {
		opts := &corev1.PodLogOptions{Previous: previous}
		applyLogTimeFilters(httptest.NewRequest("GET", "/", nil), opts, 0)
		if previous && opts.TailLines != nil || !previous && (opts.TailLines == nil || *opts.TailLines != 500) {
			t.Errorf("previous=%t: %+v", previous, opts)
		}
	}
}

func TestSinceTimeTakesPrecedenceOverHistory(t *testing.T) {
	const since = "2026-10-10T08:00:00Z"
	var archiveCalls atomic.Int32
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		archiveCalls.Add(1)
		http.Error(w, "unexpected history request", 500)
	}))
	defer archive.Close()
	t.Setenv("KVISIOR_URL", archive.URL)
	kubelet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("sinceTime") != since || q.Has("sinceSeconds") {
			t.Errorf("kubelet filters: %v", q)
		}
		io.WriteString(w, "recent\n")
	}))
	defer kubelet.Close()
	client, err := kubernetes.NewForConfig(&rest.Config{Host: kubelet.URL})
	if err != nil {
		t.Fatal(err)
	}
	s := New(context.Background(), "", client, logstore.New(central.New(), client), nil)
	for _, format := range []string{"json", "text"} {
		w := httptest.NewRecorder()
		s.handlePodLogs(w, httptest.NewRequest("GET", "/api/pods/ns/pod/logs?sinceTime="+since+"&sinceSeconds=3600&format="+format, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "recent") {
			t.Errorf("%s: %d %q", format, w.Code, w.Body.String())
		}
	}
	if n := archiveCalls.Load(); n != 0 {
		t.Errorf("%d unexpected history requests", n)
	}
}
