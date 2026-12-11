package fswatch

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"syscall"
	"time"
)

func (w *Watcher) snapDir(dir string) ([]FileEntry, error) {
	entries, gaps, err := w.snapDirWithGaps(dir)
	if len(gaps) > 0 {
		log.Printf("[fswatch] snapshot has %d unreadable paths under %s", len(gaps), dir)
	}
	return entries, err
}

func (w *Watcher) snapDirWithGaps(dir string) ([]FileEntry, []string, error) {
	return w.snapDirWithGapsCached(dir, "", nil)
}

func (w *Watcher) snapDirWithGapsCached(dir string, prefix string, prev map[string]FileEntry) ([]FileEntry, []string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()

	var entries []FileEntry
	var gaps []string
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path != "." && os.IsPermission(err) {
				gaps = append(gaps, "/"+path)
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			return err
		}
		if path == "." {
			return nil
		}
		if len(entries) >= w.snapshotLimit() {
			log.Printf("[fswatch] snapshot truncated under %s at %d entries", dir, len(entries))
			gaps = append(gaps, "/")
			return fs.SkipAll
		}
		rel := "/" + path
		info, err := root.Lstat(path)
		if err != nil {
			if os.IsPermission(err) {
				gaps = append(gaps, rel)
				return nil
			}
			return err
		}
		e := FileEntry{
			Path:  rel,
			Size:  info.Size(),
			Mtime: info.ModTime().UTC().Format(time.RFC3339Nano),
		}
		e.Metadata, err = readMetadata(root, path, info)
		if err != nil {
			if os.IsPermission(err) {
				gaps = append(gaps, rel)
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			return err
		}
		if info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= 10*1024*1024 {
			p := prev[prefix+rel]
			if p.SHA256 != "" && p.Size == e.Size && p.Mtime == e.Mtime && p.Metadata != nil && e.Metadata != nil && p.Metadata.Inode == e.Metadata.Inode && p.Metadata.Device == e.Metadata.Device && p.Metadata.Ctime != "" && p.Metadata.Ctime == e.Metadata.Ctime {
				e.SHA256 = p.SHA256
			} else {
				e.SHA256, err = hashFile(root, path, info)
			}
			if err != nil {
				if os.IsPermission(err) {
					gaps = append(gaps, rel)
					return nil
				}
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
	if len(gaps) > 0 {
		log.Printf("[fswatch] snapshot has %d unreadable paths", len(gaps))
	}
	return entries, err
}

func (w *Watcher) snapContainersWithGaps(dirs map[string]string) ([]FileEntry, []string, error) {
	return w.snapContainersWithGapsCached(dirs, nil)
}

func (w *Watcher) snapContainersWithGapsCached(dirs map[string]string, prev map[string]FileEntry) ([]FileEntry, []string, error) {
	var all []FileEntry
	var gaps []string
	for name, dir := range dirs {
		entries, missing, err := w.snapDirWithGapsCached(dir, "/containers/"+name, prev)
		if err != nil {
			return nil, nil, fmt.Errorf("container %s: %w", name, err)
		}
		for i := range entries {
			entries[i].Path = "/containers/" + name + entries[i].Path
		}
		for _, path := range missing {
			gaps = append(gaps, "/containers/"+name+path)
		}
		all = append(all, entries...)
	}
	return all, gaps, nil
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
