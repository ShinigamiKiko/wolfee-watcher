package fswatch

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func (w *Watcher) snapDir(dir string) ([]FileEntry, error) {
	entries, gaps, err := w.snapDirWithGaps(dir)
	if len(gaps) > 0 { log.Printf("[fswatch] snapshot has %d unreadable paths under %s", len(gaps), dir) }
	return entries, err
}

func (w *Watcher) snapDirWithGaps(dir string) ([]FileEntry, []string, error) {
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("upperdir not found: %s", dir)
	}

	var entries []FileEntry
	var gaps []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path != dir && os.IsPermission(err) {
				gaps = append(gaps, strings.TrimPrefix(path, dir))
				if d != nil && d.IsDir() { return filepath.SkipDir }
				return nil
			}
			return err
		}
		if path == dir {
			return nil
		}
		if len(entries) >= maxFilesPerDiff {
			return fmt.Errorf("snapshot exceeds limit of %d files", maxFilesPerDiff)
		}
		rel := strings.TrimPrefix(path, dir)
		info, err := d.Info()
		if err != nil {
			if os.IsPermission(err) { gaps = append(gaps, rel); return nil }
			return err
		}
		e := FileEntry{
			Path:  rel,
			Size:  info.Size(),
			Mtime: info.ModTime().UTC().Format(time.RFC3339Nano),
		}
		e.Metadata, err = readMetadata(path, info)
		if err != nil {
			if os.IsPermission(err) { gaps = append(gaps, rel); if d.IsDir() { return filepath.SkipDir }; return nil }
			return err
		}
		if info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= 10*1024*1024 {
			e.SHA256, err = hashFile(path, info)
			if err != nil {
				if os.IsPermission(err) { gaps = append(gaps, rel); return nil }
				return err
			}
		}
		entries = append(entries, e)
		return nil
	})
	return validateTTL(entries), gaps, err
}

// Container-qualified virtual paths keep identically named files independent.
func (w *Watcher) snapContainers(dirs map[string]string) ([]FileEntry, error) {
	entries, gaps, err := w.snapContainersWithGaps(dirs)
	if len(gaps) > 0 { log.Printf("[fswatch] snapshot has %d unreadable paths", len(gaps)) }
	return entries, err
}

func (w *Watcher) snapContainersWithGaps(dirs map[string]string) ([]FileEntry, []string, error) {
	var all []FileEntry
	var gaps []string
	for name, dir := range dirs {
		entries, missing, err := w.snapDirWithGaps(dir)
		if err != nil { return nil, nil, fmt.Errorf("container %s: %w", name, err) }
		for i := range entries { entries[i].Path = "/containers/" + name + entries[i].Path }
		for _, path := range missing { gaps = append(gaps, "/containers/"+name+path) }
		all = append(all, entries...)
	}
	return all, gaps, nil
}

func hashFile(path string, expected os.FileInfo) (string, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	opened, err := f.Stat()
	if err != nil { return "", err }
	if !opened.Mode().IsRegular() || !os.SameFile(expected, opened) || opened.Size() != expected.Size() {
		return "", fmt.Errorf("file changed during snapshot: %s", path)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, expected.Size()+1))
	if err != nil {
		return "", err
	}
	if n != expected.Size() { return "", fmt.Errorf("file size changed during snapshot: %s", path) }
	return hex.EncodeToString(h.Sum(nil)), nil
}
