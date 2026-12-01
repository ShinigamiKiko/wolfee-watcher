//go:build linux

package fswatch

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMetadataChangesAndSymlinkAreCaptured(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	w := &Watcher{}
	before, err := w.snapDir(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if before["/link"].Metadata == nil || before["/link"].Metadata.SymlinkTarget != "/dev/zero" {
		t.Fatal("symlink target not captured")
	}
	if err := os.Chmod(file, 0700); err != nil {
		t.Fatal(err)
	}
	after, err := w.snapDir(dir, before)
	if err != nil {
		t.Fatal(err)
	}
	diffs := buildDiffs(after, before, func(string) bool { return false }, "now")
	for _, d := range diffs {
		if d.Path == "/file" && d.Op == OpModified {
			return
		}
	}
	t.Fatal("chmod was not reported")
}
