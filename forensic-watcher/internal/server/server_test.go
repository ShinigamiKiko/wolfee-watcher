package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestLiveArchiveRechecksBudget(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := walkArchive(context.Background(), root, nil); err != nil {
		t.Fatal(err)
	}
	// Sparse files keep the preflight fixture small.
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		f, err := root.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(maxTarFileBytes); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	if err := walkArchive(context.Background(), root, tar.NewWriter(io.Discard)); !errors.Is(err, errTarLimit) {
		t.Fatal(err)
	}
}

func TestArchiveReportsReadErrorsAndPreservesSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "data"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("data", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := streamTar(context.Background(), &buf, root); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		if h.Name == "link" && (h.Typeflag != tar.TypeSymlink || h.Linkname != "data") {
			t.Fatal(h)
		}
	}
	if len(names) != 2 {
		t.Fatal(names)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := walkArchive(context.Background(), root, nil); err == nil {
		t.Fatal("unlinked layer accepted")
	}
	root.Close()
	if err := walkArchive(context.Background(), root, nil); err == nil {
		t.Fatal("unreadable layer accepted")
	}
}
