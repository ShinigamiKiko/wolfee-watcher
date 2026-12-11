package fswatch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"time"
)

const (
	OpAdded    = "added"
	OpModified = "modified"
	OpDeleted  = "deleted"
	OpReplaced = "replaced"
	OpRestored = "restored"
)

func (w *Watcher) GetDiff(ctx context.Context, ns, pod string) ([]FileEntry, error) {
	if w.central == nil {
		return w.getInMemDiff(ns, pod), nil
	}
	opCtx, cancel := context.WithTimeout(ctx, pgOpTimeout)
	defer cancel()
	return w.central.PullDiff(opCtx, ns, pod)
}

func (w *Watcher) pollAll(ctx context.Context) {
	ctx = context.WithValue(ctx, mountsKey{}, sync.OnceValues(readOverlayMounts))
	w.mu.RLock()
	keys := make(map[string]bool, len(w.watches)+len(w.final))
	for key := range w.watches {
		keys[key] = true
	}
	for key := range w.final {
		keys[key] = true
	}
	w.mu.RUnlock()
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for key := range keys {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			lock := w.podLock(key)
			lock.Lock()
			defer lock.Unlock()
			w.mu.RLock()
			s := w.watches[key]
			w.mu.RUnlock()
			delivered := w.flushFinal(ctx, key)
			if s != nil {
				if err := w.persistWatch(ctx, s); err != nil {
					slog.Warn("watch_register_failed", "key", key, "error", err)
				}
				if delivered {
					w.pollWatch(ctx, s)
				}
			}
		}()
	}
	wg.Wait()
}

func (w *Watcher) pollWatch(ctx context.Context, s *watchState) {
	key := s.ns + "/" + s.pod
	l, err := w.resolveLayer(ctx, s.ns, s.pod, true)
	switch {
	case err == nil && l.containerID == s.containerID:
		if err := w.diffAndStore(ctx, s); err != nil {
			slog.Warn("diff_failed", "component", "forensic-watcher/fswatch", "key", key, "error", err)
		}
	case err == nil:
		w.finalDiff(ctx, s)
		next, err := w.newWatchState(s.ns, s.pod, l)
		if err != nil {
			slog.Error("restarted_layer_unreadable", "component", "forensic-watcher/fswatch", "key", key, "container", short(l.containerID), "error", err)
			return
		}
		next.source, next.registerPending = s.source, s.registerPending
		w.mu.Lock()
		if w.watches[key] == s {
			w.watches[key] = next
		}
		w.mu.Unlock()
		slog.Info("container_restarted", "component", "forensic-watcher/fswatch", "key", key, "old_container", short(s.containerID), "new_container", short(l.containerID), "baseline_files", len(next.lastSnap))
		if w.flushFinal(ctx, key) {
			w.flushPending(ctx, next)
		}
	case errors.Is(err, errPodGone), errors.Is(err, errNotRunning):
		w.finalDiff(ctx, s)
		w.retire(ctx, s, err)
	case errors.Is(err, errOtherNode):
		w.finalDiff(ctx, s)
		w.mu.Lock()
		if w.watches[key] == s {
			delete(w.watches, key)
		}
		w.mu.Unlock()
		slog.Warn("watch_moved_node", "component", "forensic-watcher/fswatch", "key", key)
	default:
		if err := w.diffAndStore(ctx, s); err != nil {
			slog.Warn("diff_failed", "component", "forensic-watcher/fswatch", "key", key, "error", err)
		}
	}
}

func (w *Watcher) finalDiff(ctx context.Context, s *watchState) {
	current, err := w.snapDir(s.upperDir, s.lastSnap)
	if err == nil {
		diffs := buildDiffs(current, s.lastSnap, lowerLookup(s.lowerDirs), time.Now().UTC().Format(time.RFC3339))
		for i := range diffs {
			diffs[i].ContainerID = s.containerID
		}
		s.pending = append(s.pending, diffs...)
		w.storeLastSnap(s, current)
	} else if !errors.Is(err, os.ErrNotExist) {
		slog.Warn("final_snapshot_failed", "ns", s.ns, "pod", s.pod, "error", err)
	}
	if len(s.pending) > 0 && !w.flushPending(ctx, s) {
		key := s.ns + "/" + s.pod
		w.mu.Lock()
		// Keep only the captured events after the container's upperdir goes away.
		w.final[key] = append(w.final[key], &watchState{ns: s.ns, pod: s.pod, pending: s.pending})
		s.pending = nil
		w.mu.Unlock()
	}
}

func (w *Watcher) flushFinal(ctx context.Context, key string) bool {
	w.mu.RLock()
	queue := w.final[key]
	w.mu.RUnlock()
	for len(queue) > 0 {
		if !w.flushPending(ctx, queue[0]) {
			return false
		}
		queue = queue[1:]
		w.mu.Lock()
		if len(queue) == 0 {
			delete(w.final, key)
		} else {
			w.final[key] = queue
		}
		w.mu.Unlock()
	}
	return true
}
func (w *Watcher) retire(ctx context.Context, s *watchState, reason error) {
	key := s.ns + "/" + s.pod
	w.mu.Lock()
	if w.watches[key] == s {
		delete(w.watches, key)
	}
	w.mu.Unlock()
	if w.central != nil {
		opCtx, cancel := context.WithTimeout(ctx, pgOpTimeout)
		defer cancel()
		if err := w.central.DeleteWatch(opCtx, s.ns, s.pod); err != nil {
			slog.Error("watch_unregister_failed", "component", "forensic-watcher/fswatch", "key", key, "error", err)
		}
	}
	slog.Info("watch_stopped", "component", "forensic-watcher/fswatch", "key", key, "reason", reason)
}

func (w *Watcher) diffAndStore(ctx context.Context, s *watchState) error {
	if !w.flushPending(ctx, s) {
		return fmt.Errorf("previous events awaiting delivery")
	}
	prev := w.copyLastSnap(s)
	current, err := w.snapDir(s.upperDir, prev)
	if err != nil {
		return err
	}
	diffs := buildDiffs(current, prev, lowerLookup(s.lowerDirs), time.Now().UTC().Format(time.RFC3339))
	if len(diffs) == 0 {
		w.storeLastSnap(s, current)
		return nil
	}
	for i := range diffs {
		diffs[i].ContainerID = s.containerID
	}
	slog.Info("diff_found", "component", "forensic-watcher/fswatch", "ns", s.ns, "pod", s.pod, "changes", len(diffs))
	s.pending = diffs
	w.storeLastSnap(s, current)
	if !w.flushPending(ctx, s) {
		return errors.New("captured events awaiting delivery")
	}
	return nil
}

func (w *Watcher) flushPending(ctx context.Context, s *watchState) bool {
	for len(s.pending) > 0 {
		n := min(len(s.pending), maxFilesPerDiff)
		if err := w.insertDiffs(ctx, s, s.pending[:n]); err != nil {
			slog.Warn("event_store_failed", "ns", s.ns, "pod", s.pod, "error", err)
			return false
		}
		s.pending = s.pending[n:]
	}
	s.pending = nil
	return true
}

func lowerLookup(lowers []string) func(string) bool {
	return func(path string) bool {
		for _, lower := range lowers {
			info, err := os.Lstat(filepath.Join(lower, path))
			if err != nil {
				continue
			}
			return !isOverlayWhiteout(info)
		}
		return false
	}
}

func baselineEntries(current map[string]FileEntry, inLower func(string) bool, now, containerID string) []FileEntry {
	out := make([]FileEntry, 0, len(current))
	for path, cur := range current {
		e := cur
		e.SnappedAt = now
		e.ContainerID = containerID
		e.Baseline = true
		switch cur.kind {
		case kindWhiteout:
			e.Op = OpDeleted
		case kindOpaqueDir:
			e.Op = OpReplaced
		default:
			e.Op = OpAdded
			if inLower(path) {
				e.Op = OpModified
			}
		}
		out = append(out, e)
	}
	sortEntries(out)
	return out
}

func buildDiffs(current, prev map[string]FileEntry, inLower func(string) bool, now string) []FileEntry {
	var diffs []FileEntry
	for path, cur := range current {
		p, had := prev[path]
		e := cur
		e.SnappedAt = now
		switch cur.kind {
		case kindWhiteout:
			if had && p.kind == kindWhiteout {
				continue
			}
			e.Op = OpDeleted
			if had && p.kind == kindFile {
				e.Size, e.Mtime = p.Size, p.Mtime
			}
		case kindOpaqueDir:
			if had && p.kind == kindOpaqueDir {
				continue
			}
			e.Op = OpReplaced
		default:
			switch {
			case !had || p.kind != kindFile:
				e.Op = OpAdded
				if inLower(path) {
					e.Op = OpModified
				}
			case p.SHA256 != cur.SHA256 || p.Mtime != cur.Mtime || p.Size != cur.Size || !reflect.DeepEqual(p.Metadata, cur.Metadata):
				e.Op = OpModified
			default:
				continue
			}
		}
		diffs = append(diffs, e)
	}
	for path, p := range prev {
		if _, ok := current[path]; ok {
			continue
		}
		switch p.kind {
		case kindOpaqueDir:
			continue
		case kindWhiteout:
			diffs = append(diffs, FileEntry{Path: path, Op: OpRestored, SnappedAt: now})
		default:
			diffs = append(diffs, FileEntry{Path: path, Op: OpDeleted, Size: p.Size, Mtime: p.Mtime, Metadata: p.Metadata, SnappedAt: now})
		}
	}
	sortEntries(diffs)
	return diffs
}

func sortEntries(entries []FileEntry) {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
}

func (w *Watcher) copyLastSnap(s *watchState) map[string]FileEntry {
	w.mu.RLock()
	defer w.mu.RUnlock()
	prev := make(map[string]FileEntry, len(s.lastSnap))
	for k, v := range s.lastSnap {
		prev[k] = v
	}
	return prev
}

func (w *Watcher) storeLastSnap(s *watchState, current map[string]FileEntry) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s.lastSnap = current
}

func (w *Watcher) insertDiffs(ctx context.Context, s *watchState, diffs []FileEntry) error {
	if w.central == nil {
		return nil
	}
	iCtx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	if err := w.central.PushEvents(iCtx, s.ns, s.pod, diffs); err != nil {
		return fmt.Errorf("push forensic events: %w", err)
	}
	return nil
}

func (w *Watcher) getInMemDiff(ns, pod string) []FileEntry {
	w.mu.RLock()
	defer w.mu.RUnlock()
	s, ok := w.watches[ns+"/"+pod]
	if !ok {
		return nil
	}
	return baselineEntries(s.lastSnap, lowerLookup(s.lowerDirs), s.startedAt.UTC().Format(time.RFC3339), s.containerID)
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
