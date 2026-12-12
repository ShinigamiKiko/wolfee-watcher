package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wolfee-watcher/sensor/internal/central"
	"github.com/wolfee-watcher/sensor/internal/collector"
	"github.com/wolfee-watcher/sensor/internal/logstore"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestCacheReadRacingWithCollection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	at := time.Now().UTC()
	cached := collector.Snapshot{CollectedAt: at, Pods: []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "ns"}, Spec: corev1.PodSpec{NodeName: "old"}}}}
	encode := func(s collector.Snapshot) []byte {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		gz, err := gzipBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		return gz
	}
	var body atomic.Value
	body.Store(encode(cached))
	first := atomic.Bool{}
	started := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if first.CompareAndSwap(false, true) {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("X-Snapshot-ETag", `"remote"`)
		w.Write(body.Load().([]byte))
	}))
	defer upstream.Close()
	t.Setenv("KVISIOR_URL", upstream.URL)
	server := New(ctx, "", nil, logstore.New(central.New(), nil), nil)
	result := make(chan string, 1)
	go func() { _, tag, _ := server.refreshSnapshotFromPG(ctx, true); result <- tag }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	local := cached
	local.CollectedAt = at.Add(time.Second)
	local.Pods = []corev1.Pod{*cached.Pods[0].DeepCopy()}
	local.Pods[0].Spec.NodeName = "new"
	server.SetSnapshot(&local)
	close(release)
	if got := <-result; got != server.snapETag || got == `"remote"` {
		t.Fatalf("stale fallback ETag %s", got)
	}
	server.syncPodNodeFromPG()
	if server.podNode["ns/web"] != "new" {
		t.Fatal("old cache replaced the local routing index")
	}
	body.Store(encode(collector.Snapshot{CollectedAt: at.Add(2 * time.Second)}))
	server.syncPodNodeFromPG()
	if server.podNode == nil || len(server.podNode) != 0 || server.snapETag != `"remote"` {
		t.Fatal("newer empty snapshot did not replace the old one")
	}
}

func TestForensicTargetStatus(t *testing.T) {
	for _, tc := range []struct {
		index  map[string]string
		status int
	}{
		{nil, http.StatusServiceUnavailable}, {map[string]string{}, http.StatusNotFound}, {map[string]string{"ns/pod": ""}, http.StatusConflict},
	} {
		server := &Server{podNode: tc.index}
		w := httptest.NewRecorder()
		server.handleForensicDiff(w, httptest.NewRequest("GET", "/api/forensic/diff/ns/pod", nil))
		if w.Code != tc.status {
			t.Errorf("index %v: got %d want %d", tc.index, w.Code, tc.status)
		}
	}
}

func TestSnapshotEncodingNegotiation(t *testing.T) {
	s := New(context.Background(), "", nil, nil, nil)
	s.SetSnapshot(&collector.Snapshot{CollectedAt: time.Now()})
	for _, tc := range []struct {
		header, encoding string
		status           int
	}{
		{"gzip;q=0, identity;q=1", "", 200}, {"GZip", "gzip", 200}, {"xgzip", "", 200},
		{"gzip;q=0.1, identity;q=0.8", "", 200}, {"*;q=1, gzip;q=0", "", 200}, {"*;q=0", "", 406},
	} {
		r := httptest.NewRequest("GET", "/api/snapshot", nil)
		r.Header.Set("Accept-Encoding", tc.header)
		w := httptest.NewRecorder()
		s.handleSnapshot(w, r)
		if w.Code != tc.status || w.Header().Get("Content-Encoding") != tc.encoding || w.Header().Get("Vary") != "Accept-Encoding" {
			t.Errorf("%s: %d %v", tc.header, w.Code, w.Header())
		}
	}
}

func TestIdenticalSnapshotRetriesFailedPersistence(t *testing.T) {
	var attempts atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	t.Setenv("KVISIOR_URL", upstream.URL)
	server := New(context.Background(), "", nil, logstore.New(central.New(), nil), nil)
	now := time.Now()
	server.SetSnapshot(&collector.Snapshot{CollectedAt: now})
	tag := server.snapETag
	for i := 1; i <= 2; i++ {
		server.SetSnapshot(&collector.Snapshot{CollectedAt: now.Add(time.Duration(i) * time.Minute)})
	}
	if attempts.Load() != 2 || tag != server.snapETag || server.persistedETag != tag {
		t.Fatalf("attempts=%d local=%s persisted=%s", attempts.Load(), server.snapETag, server.persistedETag)
	}
}

func TestIdenticalSnapshotRepopulatesRestartedEdge(t *testing.T) {
	var cached atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/push/snapshot-cache" || r.URL.Query().Get("etag") == "" {
			t.Errorf("unexpected request %v", r.URL)
		}
		cached.Store(true)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	t.Setenv("KVISIOR_URL", upstream.URL)
	server := New(context.Background(), "", nil, logstore.New(central.New(), nil), nil)
	server.SetSnapshot(&collector.Snapshot{CollectedAt: time.Now()})
	if !cached.Swap(false) {
		t.Fatal("initial snapshot missing")
	}
	<-server.SnapshotChanges()
	server.persistedAt = time.Now().Add(-snapshotCacheRefresh)
	server.SetSnapshot(&collector.Snapshot{CollectedAt: time.Now()})
	if !cached.Load() {
		t.Fatal("edge cache did not recover")
	}
	select {
	case <-server.SnapshotChanges():
		t.Fatal("cache refresh triggered a second evaluation of unchanged data")
	default:
	}
}
