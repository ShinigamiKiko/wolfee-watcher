package fswatch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestPendingDiffSurvivesRestartAndIsRetried(t *testing.T) {
	dir := t.TempDir()
	upper := t.TempDir()
	if err := os.WriteFile(filepath.Join(upper, "new"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	serverOK := false
	pushes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pushes++
		if !serverOK {
			http.Error(w, "offline", 503)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	client := &CentralClient{base: srv.URL, hc: srv.Client()}
	s := &watchState{ns: "ns", pod: "pod", upperDir: upper, lastSnap: map[string]FileEntry{}}
	w := &Watcher{stateDir: dir, central: client, watches: map[string]*watchState{"ns/pod": s}}
	if err := w.saveState(s); err != nil {
		t.Fatal(err)
	}
	if err := w.diffAndStore(context.Background(), s); err == nil {
		t.Fatal("push must fail")
	}
	restarted := &Watcher{stateDir: dir, central: client, watches: map[string]*watchState{}}
	if err := restarted.Restore(); err != nil {
		t.Fatal(err)
	}
	recovered := restarted.watches["ns/pod"]
	if recovered == nil || len(recovered.pending) != 1 {
		t.Fatalf("pending changes not restored: %+v", recovered)
	}
	serverOK = true
	if err := restarted.diffAndStore(context.Background(), recovered); err != nil {
		t.Fatal(err)
	}
	if pushes != 2 || len(recovered.pending) != 0 || len(recovered.lastSnap) != 1 {
		t.Fatalf("retry failed: pushes=%d state=%+v", pushes, recovered)
	}
}

func TestSnapshotsKeepContainerPathsIndependent(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	for _, dir := range []string{first, second} {
		if err := os.WriteFile(filepath.Join(dir, "same"), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := (&Watcher{}).snapContainers(map[string]string{"app": first, "sidecar": second})
	if err != nil {
		t.Fatal(err)
	}
	got := mapEntriesByPath(entries)
	if len(got) != 2 || got["/containers/app/same"].Path == "" || got["/containers/sidecar/same"].Path == "" {
		t.Fatalf("container snapshots collided: %+v", got)
	}
}

func TestUnreadablePathsDoNotBecomeDeletions(t *testing.T) {
	previous := map[string]FileEntry{"/containers/app/closed/file": {Path: "/containers/app/closed/file"}, "/containers/app/visible": {Path: "/containers/app/visible"}}
	current := map[string]FileEntry{}
	preserveInaccessible(current, previous, []string{"/containers/app/closed"})
	diff := buildDiffs(current, previous)
	if len(diff) != 1 || diff[0].Path != "/containers/app/visible" || diff[0].Op != "deleted" {
		t.Fatalf("unexpected diff: %+v", diff)
	}
}

func TestMetadataNotAcknowledgedByLegacyFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	c := &CentralClient{base: srv.URL, hc: srv.Client()}
	err := c.PushEvents(context.Background(), "ns", "pod", []FileEntry{{Path: "/file", Metadata: &FileMetadata{Mode: 0600}}})
	if err == nil {
		t.Fatal("legacy HTTP 200 must not acknowledge metadata delivery")
	}
}

func TestStoppingWatchKeepsUnacknowledgedFinalDiff(t *testing.T) {
	upper, stateDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(upper, "final"), []byte("marker"), 0600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer srv.Close()
	s := &watchState{ns: "ns", pod: "pod", upperDir: upper, lastSnap: map[string]FileEntry{}}
	w := &Watcher{central: &CentralClient{base: srv.URL, hc: srv.Client()}, stateDir: stateDir, watches: map[string]*watchState{"ns/pod": s}}
	if err := w.StopWatch(context.Background(), "ns", "pod"); err == nil {
		t.Fatal("stop acknowledged offline receiver")
	}
	restarted := &Watcher{stateDir: stateDir, watches: map[string]*watchState{}}
	if err := restarted.Restore(); err != nil {
		t.Fatal(err)
	}
	got := restarted.watches["ns/pod"]
	if got == nil || len(got.pending) != 1 || got.pending[0].Path != "/final" {
		t.Fatalf("final diff missing after restart: %+v", got)
	}
}
