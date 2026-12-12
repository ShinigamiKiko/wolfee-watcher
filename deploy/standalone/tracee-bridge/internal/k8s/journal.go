package k8s

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/wolfee-watcher/pkg/alerts"
)

const podTTL = 24 * time.Hour
const maxJournalBytes = 32 << 20

type cacheEntry struct {
	ID   string
	Info PodInfo
	Seen time.Time
}
type podJournal struct {
	mu    sync.Mutex
	path  string
	saved map[string]time.Time
}

// Restore before the spool worker can replay anything. The informer cannot
// recover identities of containers deleted while the bridge was down.
func (pc *PodCache) restore(base string) {
	j := &podJournal{path: filepath.Join(base, "tracee-pod-cache.jsonl"), saved: make(map[string]time.Time)}
	pc.journal = j
	f, err := os.Open(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		slog.Warn("pod_cache_open_failed", "error", err)
		return
	}
	defer f.Close()
	now := time.Now()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var rec cacheEntry
		if json.Unmarshal(scanner.Bytes(), &rec) != nil || rec.ID == "" || rec.Info.PodUID == "" ||
			rec.Seen.After(now) || now.Sub(rec.Seen) >= podTTL || !rec.Seen.After(pc.seen[rec.ID]) {
			continue
		}
		pc.cache[rec.ID] = rec.Info
		pc.seen[rec.ID] = rec.Seen
		pc.indexPrefix(rec.ID)
		j.saved[rec.ID] = rec.Seen
	}
	if err := scanner.Err(); err != nil {
		slog.Warn("pod_cache_read_failed", "error", err)
	}
	slog.Info("pod_cache_restored", "entries", len(j.saved))
}

func (j *podJournal) record(pc *PodCache, entries map[string]PodInfo, now time.Time, deleted bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	var rows []cacheEntry
	for id, info := range entries {
		if info.PodUID == "" || !deleted && now.Sub(j.saved[id]) < time.Hour {
			continue
		}
		rows = append(rows, cacheEntry{id, info, now})
	}
	if len(rows) == 0 {
		return
	}
	if err := j.write(pc, rows); err != nil {
		slog.Warn("pod_cache_persist_failed", "error", err)
		return
	}
	for _, r := range rows {
		j.saved[r.ID] = r.Seen
	}
}

// One fsync per pod update, never per syscall. No disk IO under the lookup
// lock. Newline boundaries isolate torn writes from subsequent appends.
func (j *podJournal) write(pc *PodCache, rows []cacheEntry) error {
	lock, err := os.OpenFile(j.path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = alerts.LockCaptureFile(lock); err != nil {
		return err
	}
	info, err := os.Stat(j.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	buf.WriteByte('\n')
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	if info != nil && info.Size()+int64(buf.Len()) > maxJournalBytes {
		return j.compact(pc)
	}
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(buf.Bytes()); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if info == nil {
		return syncParent(j.path)
	}
	return nil
}

func (j *podJournal) compact(pc *PodCache) error {
	saved := make(map[string]time.Time)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	pc.mu.RLock()
	for id, info := range pc.cache {
		seen := pc.seen[id]
		if info.PodUID == "" || time.Since(seen) >= podTTL {
			continue
		}
		if err := enc.Encode(cacheEntry{id, info, seen}); err != nil {
			pc.mu.RUnlock()
			return err
		}
		if buf.Len() > maxJournalBytes {
			pc.mu.RUnlock()
			return errors.New("pod cache journal capacity reached")
		}
		saved[id] = seen
	}
	pc.mu.RUnlock()
	tmp := j.path + ".next"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(buf.Bytes()); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(tmp, j.path); err != nil {
		return err
	}
	if err = syncParent(j.path); err != nil {
		return err
	}
	j.saved = saved
	return nil
}

func syncParent(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
