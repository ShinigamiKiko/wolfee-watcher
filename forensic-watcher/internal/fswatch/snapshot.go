package fswatch

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	maxHashBytes = 10 << 20
	aufsWhiteout = ".wh."
	aufsOpaque   = ".wh..wh..opq"
)

const (
	kindFile = iota
	kindWhiteout
	kindOpaqueDir
)

func (w *Watcher) snapDir(dir string, prev map[string]FileEntry) (map[string]FileEntry, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open upperdir: %w", err)
	}
	defer root.Close()
	out := make(map[string]FileEntry)
	truncated := false
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		if len(out) >= w.snapshotLimit() {
			truncated = true
			return fs.SkipAll
		}
		rel := "/" + name
		base := filepath.Base(rel)
		if base == aufsOpaque {
			parent := filepath.Dir(rel)
			out[parent+"/"] = FileEntry{Path: parent + "/", kind: kindOpaqueDir}
			return nil
		}
		if strings.HasPrefix(base, aufsWhiteout) {
			target := filepath.Join(filepath.Dir(rel), strings.TrimPrefix(base, aufsWhiteout))
			out[target] = FileEntry{Path: target, kind: kindWhiteout}
			return nil
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if isOverlayWhiteout(info) {
			out[rel] = FileEntry{Path: rel, kind: kindWhiteout}
			return nil
		}
		e := FileEntry{
			Path:  rel,
			Size:  info.Size(),
			Mtime: info.ModTime().UTC().Format(time.RFC3339Nano),
		}
		metadata, err := readMetadata(root, name, info)
		if err != nil {
			return fmt.Errorf("read metadata for %s: %w", name, err)
		}
		e.Metadata = metadata
		if info.IsDir() && metadata.OverlayOpaque {
			out[rel+"/"] = FileEntry{Path: rel + "/", kind: kindOpaqueDir}
		}
		if metadata.Whiteout {
			e.kind = kindWhiteout
		}
		if info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= maxHashBytes {
			if p, ok := prev[rel]; ok && p.kind == kindFile && p.Size == e.Size && p.Mtime == e.Mtime && p.Metadata != nil && p.Metadata.Ctime == metadata.Ctime && p.Metadata.Inode == metadata.Inode && p.Metadata.Device == metadata.Device && p.SHA256 != "" {
				e.SHA256 = p.SHA256
			} else {
				e.SHA256, err = hashFile(root, name, info)
				if err != nil {
					return err
				}
			}
		}
		out[rel] = e
		return nil
	})
	if err != nil {
		return nil, err
	}
	if truncated {
		slog.Warn("snapshot_truncated", "dir", dir, "entries", len(out))
		// Unknown paths may still exist beyond the scan boundary.
		for path, old := range prev {
			if _, seen := out[path]; !seen {
				out[path] = old
			}
		}
	}
	return out, nil
}

func isOverlayWhiteout(info fs.FileInfo) bool {
	if info.Mode()&fs.ModeCharDevice == 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Rdev == 0
}

func hashFile(root *os.Root, name string, expected os.FileInfo) (string, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || !os.SameFile(info, expected) || info.Size() != expected.Size() {
		return "", fmt.Errorf("file changed before hashing %s", name)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
	if err != nil {
		return "", err
	}
	if n != info.Size() {
		return "", fmt.Errorf("file size changed while hashing %s", name)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
