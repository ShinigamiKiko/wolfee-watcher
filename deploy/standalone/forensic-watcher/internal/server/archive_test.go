package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestArchiveUsesRelativePathsAndReportsSkippedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := streamTar(context.Background(), &buf, dir); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	entries := map[string]bool{}
	var manifest struct {
		Atomic   bool `json:"atomic"`
		Complete bool `json:"complete_rootfs"`
	}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		entries[h.Name] = true
		if h.Name == "FORENSIC-MANIFEST.json" {
			if err := json.NewDecoder(tr).Decode(&manifest); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !entries["files/file"] || !entries["files/link"] || !entries["FORENSIC-MANIFEST.json"] || manifest.Atomic || manifest.Complete {
		t.Fatalf("unexpected archive: %+v %+v", entries, manifest)
	}
}

func TestArchivePreservesXattr(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(path, "user.wolfee-test", []byte{0, 1, 255}, 0); err != nil {
		t.Skipf("xattrs unavailable: %v", err)
	}
	var buf bytes.Buffer
	if err := streamTar(context.Background(), &buf, dir); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Name != "files/file" {
			continue
		}
		key := "WOLFE.xattr." + base64.RawURLEncoding.EncodeToString([]byte("user.wolfee-test"))
		got, err := base64.StdEncoding.DecodeString(h.PAXRecords[key])
		if err != nil || !bytes.Equal(got, []byte{0, 1, 255}) {
			t.Fatalf("xattr lost: %v %v", got, err)
		}
		return
	}
	t.Fatal("file missing")
}

func TestArchiveIncludesAllContainerRoots(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(first, "file"), []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(second, "file"), []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := streamTarRoots(context.Background(), &buf, map[string]string{"app": first, "sidecar": second}); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	found := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Name == "files/containers/app/file" || h.Name == "files/containers/sidecar/file" {
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			found[h.Name] = string(b)
		}
	}
	if found["files/containers/app/file"] != "first" || found["files/containers/sidecar/file"] != "second" {
		t.Fatalf("container files missing: %+v", found)
	}
}

func TestMissingArchiveRootFails(t *testing.T) {
	var buf bytes.Buffer
	err := streamTar(context.Background(), &buf, filepath.Join(t.TempDir(), "missing"))
	if !os.IsNotExist(err) || buf.Len() != 0 {
		t.Fatalf("missing root produced %d bytes: %v", buf.Len(), err)
	}
}
