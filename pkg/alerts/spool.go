package alerts

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Acknowledged files remain on persistent storage until delivery succeeds.
// The caller must mount DELIVERY_SPOOL_DIR on storage surviving pod replacement.
type diskSpool[T any] struct{ dir string }

func openSpool[T any](base, name string) (*diskSpool[T], error) {
	dir := filepath.Join(base, strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(name))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return &diskSpool[T]{dir: dir}, nil
}

func NewDeliveryID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Errorf("delivery ID: %w", err))
	}
	return hex.EncodeToString(b[:])
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (s *diskSpool[T]) push(item T) error {
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".pending-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	name := fmt.Sprintf("%020d-%s.json", time.Now().UnixNano(), NewDeliveryID())
	if err := os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		return err
	}
	return syncDir(s.dir)
}

func (s *diskSpool[T]) files() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			files = append(files, filepath.Join(s.dir, e.Name()))
		}
	}
	sort.Strings(files)
	return files, nil
}

// Claim the whole queue, preserving order across rolling replacements on a node.
// flock is released by the kernel even if the process is killed.
func (s *diskSpool[T]) claim() (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(s.dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := lockSpool(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
