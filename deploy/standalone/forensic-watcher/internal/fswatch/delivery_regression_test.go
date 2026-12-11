package fswatch

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTruncatedSnapshotPreservesUnscannedFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	w := &Watcher{fileLimit: 2}
	entries, gaps, err := w.snapDirWithGaps(dir)
	if err != nil || len(entries) != 2 || len(gaps) != 1 || gaps[0] != "/" {
		t.Fatalf("entries=%d gaps=%v err=%v", len(entries), gaps, err)
	}
	current := mapEntriesByPath(entries)
	preserveInaccessible(current, map[string]FileEntry{"/c": {Path: "/c"}}, gaps)
	if _, ok := current["/c"]; !ok {
		t.Fatal("unscanned file was lost")
	}
}

func TestDiffDetectsSizeChange(t *testing.T) {
	old := map[string]FileEntry{"/large": {Path: "/large", Size: 1, Mtime: "same"}}
	cur := map[string]FileEntry{"/large": {Path: "/large", Size: 2, Mtime: "same"}}
	diff := buildDiffs(cur, old)
	if len(diff) != 1 || diff[0].Op != "modified" {
		t.Fatalf("unexpected diff: %+v", diff)
	}
}

func TestSnapshotDetectsPermissionsAndSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("first", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	w := &Watcher{}
	before, _, err := w.snapDirWithGaps(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("second", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	after, _, err := w.snapDirWithGaps(dir)
	if err != nil {
		t.Fatal(err)
	}
	changes := buildDiffs(mapEntriesByPath(after), mapEntriesByPath(before))
	if len(changes) != 2 {
		t.Fatalf("expected mode and link changes, got %+v", changes)
	}
}

func TestHashRejectsReplacedSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", path); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := hashFile(root, "file", info); err == nil {
		t.Fatal("must reject replacement symlink")
	}
}

func TestOverlayWhiteoutAndOpaqueEvents(t *testing.T) {
	old := map[string]FileEntry{"/tool": {Path: "/tool", Metadata: &FileMetadata{Type: "regular"}}}
	current := map[string]FileEntry{
		"/tool": {Path: "/tool", Metadata: &FileMetadata{Whiteout: true}},
		"/dir":  {Path: "/dir", Metadata: &FileMetadata{OverlayOpaque: true}},
	}
	events := buildDiffs(current, old)
	deleted, opaque := false, false
	for _, e := range events {
		if e.Path == "/tool" && e.Op == "deleted" {
			deleted = true
		}
		if e.Path == "/dir" && e.Op == "opaque" {
			opaque = true
		}
	}
	if !deleted || !opaque {
		t.Fatalf("missing overlay events: %+v", events)
	}
}
