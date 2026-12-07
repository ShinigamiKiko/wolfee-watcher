package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"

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
	tail := logTail{limit: 1000}
	for _, line := range lines {
		tail.add(line)
	}
	kept, cut := tail.lines, tail.cut
	if !cut || len(kept) == 0 || kept[len(kept)-1].Log != "newest" {
		t.Fatalf("kept=%d cut=%v last=%q", len(kept), cut, kept[len(kept)-1].Log)
	}
	tail = logTail{limit: 1 << 20}
	for _, line := range lines[:3] {
		tail.add(line)
	}
	if all, cut := tail.lines, tail.cut; cut || len(all) != 3 {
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

func TestFreshOverlapAndInterruptedRead(t *testing.T) {
	const ts = "2026-10-10T08:00:00Z"
	var mark archiveWatermark
	mark.observe(ts, "already archived")
	in := strings.NewReader("2026-10-10T08:00:00.000000010Z already archived\n2026-10-10T08:00:00.000000500Z new\n2026-10-10T08:00:00.000000700Z already archived\n")
	var got []string
	err := scanFreshLogs(io.MultiReader(in, iotest.ErrReader(io.ErrUnexpectedEOF)), mark, func(l logstore.LogLine) error {
		got = append(got, l.Log)
		return nil
	})
	if err != io.ErrUnexpectedEOF || strings.Join(got, ",") != "new,already archived" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestTextByteLimit(t *testing.T) {
	for _, input := range []string{"abc", "abcd", "abcde"} {
		var out strings.Builder
		_, err := io.Copy(&exportWriter{dst: &out, left: 4}, strings.NewReader(input))
		finishExport(&out, err)
		if len(input) <= 4 && out.String() != input || len(input) > 4 && !strings.HasPrefix(out.String(), "abcd\nWOLFEE: log export truncated") {
			t.Fatalf("%q: %q", input, out.String())
		}
	}
}

func TestKubeletLineCap(t *testing.T) {
	for _, extra := range []bool{false, true} {
		body := strings.Repeat("x\n", maxKubeletTailLines)
		if extra {
			body = "earliest\n" + body
		}
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("tailLines") != "10001" {
				t.Errorf("tailLines=%s", r.URL.Query().Get("tailLines"))
			}
			io.WriteString(w, body)
		}))
		client, err := kubernetes.NewForConfig(&rest.Config{Host: upstream.URL})
		if err != nil {
			t.Fatal(err)
		}
		s := New(context.Background(), "", client, nil, nil)
		w := httptest.NewRecorder()
		s.handlePodLogs(w, httptest.NewRequest("GET", "/api/pods/ns/p/logs?sinceSeconds=60", nil))
		upstream.Close()
		var result struct {
			Logs      string
			Truncated bool
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Truncated != extra || result.Logs != strings.Repeat("x\n", maxKubeletTailLines) {
			t.Fatalf("extra=%t truncated=%t bytes=%d error=%v", extra, result.Truncated, len(result.Logs), err)
		}
	}
}

func TestMergedFreshLogResponses(t *testing.T) {
	const ts = "2026-10-10T08:00:00Z"
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("stream") == "1" {
			fmt.Fprintln(w, ts+" archive")
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"lines": []logstore.LogLine{{Timestamp: ts, Log: "archive"}}})
	}))
	defer archive.Close()
	t.Setenv("KVISIOR_URL", archive.URL)
	var interrupt atomic.Bool
	const count = 65
	chunk := ts + " " + strings.Repeat("x", 64<<10) + "\n"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if interrupt.Load() {
			w.Header().Set("Content-Length", "1000")
			fmt.Fprintln(w, "2026-10-10T08:00:00.000000500Z partial")
			return
		}
		fmt.Fprintln(w, ts+" archive")
		for range count {
			io.WriteString(w, chunk)
		}
		fmt.Fprintln(w, "2026-10-10T08:00:00.000000999Z latest")
	}))
	defer upstream.Close()
	client, err := kubernetes.NewForConfig(&rest.Config{Host: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	s := New(context.Background(), "", client, logstore.New(central.New(), client), nil)
	for _, broken := range []bool{false, true} {
		interrupt.Store(broken)
		for _, format := range []string{"json", "text"} {
			w := httptest.NewRecorder()
			s.handlePodLogs(w, httptest.NewRequest("GET", "/api/pods/ns/p/logs?container=c&sinceSeconds=60&format="+format, nil))
			if format == "text" {
				got := w.Body.String()
				if broken {
					if !strings.Contains(got, "partial\n") || !strings.Contains(got, "log export interrupted") {
						t.Error("missing partial text or error")
					}
				} else if !strings.HasSuffix(got, " latest\n") || strings.Count(got, chunk) != count || strings.Count(got, " archive\n") != 1 {
					t.Error("incomplete or duplicated merged export")
				}
				continue
			}
			var got struct {
				Logs                   string
				Truncated, Interrupted bool
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if !got.Truncated || got.Interrupted != broken {
				t.Errorf("wrong status on broken=%t", broken)
			}
			if broken && !strings.HasSuffix(got.Logs, " partial") || !broken && (!strings.HasSuffix(got.Logs, " latest") || len(got.Logs) > maxPodLogBytes) {
				t.Error("wrong JSON suffix")
			}
		}
	}
}

func TestKubeletOnlyLogs(t *testing.T) {
	t.Setenv("SENSOR_KUBELET_LOGS_ONLY", "true")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/ns/pods/p/log" || r.URL.Query().Get("timestamps") != "true" {
			t.Errorf("unexpected request %s", r.URL)
		}
		fmt.Fprintln(w, "2026-10-10T08:00:00Z live")
	}))
	defer upstream.Close()
	client, err := kubernetes.NewForConfig(&rest.Config{Host: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(context.Background(), "", client, &logstore.Store{}, nil)
	for _, format := range []string{"json", "text"} {
		w := httptest.NewRecorder()
		srv.handlePodLogs(w, httptest.NewRequest("GET", "/api/pods/ns/p/logs?sinceSeconds=60&format="+format, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "2026-10-10T08:00:00Z live") {
			t.Fatalf("%s: %d %s", format, w.Code, w.Body.String())
		}
	}
}
