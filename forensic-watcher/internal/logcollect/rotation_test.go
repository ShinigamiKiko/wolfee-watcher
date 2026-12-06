package logcollect

import (
	"context"
	"fmt"
	"github.com/wolfee-watcher/forensic-watcher/internal/fswatch"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadsRotatedFilesAndSkipsCompressed(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"0.log":                    "2026-10-10T08:00:03.000000000Z stdout F third\n",
		"0.log.20261010-080002":    "2026-10-10T08:00:01.000000000Z stdout F first\n2026-10-10T08:00:02.000000000Z stdout F second\n",
		"0.log.20261009-120000.gz": "binary",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files, err := logFiles(dir)
	if err != nil || len(files) != 2 {
		t.Fatalf("files %v: %v", files, err)
	}
	batches, _ := startCentral(t, nil)
	c := New(dir, "node-test", fswatch.NewCentralClient(), nil)
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	if err := c.collectContainer(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	if got := len(flatten(*batches)); got != 3 {
		t.Fatalf("got %d lines", got)
	}
}

func TestRotationAndPodNameReuse(t *testing.T) {
	batches, _ := startCentral(t, nil)
	root := t.TempDir()
	c := New(root, "node-test", fswatch.NewCentralClient(), nil)
	write := func(uid, body string) string {
		dir := filepath.Join(root, "ns_pod_"+uid, "app")
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "0.log"), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dir := write("old", "2026-10-10T08:00:02Z stdout F original\n")
	c.poll(context.Background())
	if err := os.Rename(filepath.Join(dir, "0.log"), filepath.Join(dir, "0.log.rotated")); err != nil {
		t.Fatal(err)
	}
	write("old", "2026-10-10T08:00:02Z stdout F new-file-with-a-longer-line\n")
	write("new", "2026-10-10T08:00:01Z stdout F another-pod\n")
	c.poll(context.Background())
	c.poll(context.Background())
	lines := flatten(*batches)
	if len(lines) != 3 {
		t.Fatalf("delivered lines: %v", lines)
	}
	got := map[string]bool{}
	for _, line := range lines {
		got[line] = true
	}
	if !got["original"] || !got["new-file-with-a-longer-line"] || !got["another-pod"] {
		t.Fatal(lines)
	}
}

func TestEqualTimestampsResumeAcrossChunksAndRestart(t *testing.T) {
	batches, _ := startCentral(t, func(n int) bool { return n == 2 })
	root := t.TempDir()
	dir := filepath.Join(root, "ns_pod_uid", "app")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	var lines strings.Builder
	const total = maxLinesPerBatch + 2
	for i := 0; i < total; i++ {
		fmt.Fprintf(&lines, "2026-10-10T08:00:01Z stdout F line-%d\n", i)
	}
	if err := os.WriteFile(filepath.Join(dir, "0.log"), []byte(lines.String()), 0644); err != nil {
		t.Fatal(err)
	}
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	c := New(root, "node-test", fswatch.NewCentralClient(), nil)
	if err := c.collectContainer(context.Background(), ct); err == nil {
		t.Fatal("expected second request to fail")
	}
	c = New(root, "node-test", fswatch.NewCentralClient(), nil)
	if err := c.collectContainer(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	if len(*batches) != 2 || len((*batches)[0]) != maxLinesPerBatch || len((*batches)[1]) != 2 {
		t.Fatal("incorrect batches")
	}
}
