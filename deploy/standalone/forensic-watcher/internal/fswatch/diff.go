package fswatch

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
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
	states := make([]*watchState, 0, len(w.watches))
	for _, s := range w.watches {
		states = append(states, s)
	}
	w.mu.RUnlock()

	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, s := range states {
		wg.Add(1)
		sem <- struct{}{}
		go func(s *watchState) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := w.diffAndStore(ctx, s); err != nil {
				log.Printf("[fswatch] diff %s/%s: %v — baseline kept, retrying next poll", s.ns, s.pod, err)
			}
		}(s)
	}
	wg.Wait()
}

func (w *Watcher) diffAndStore(ctx context.Context, s *watchState) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	w.mu.RLock()
	active := w.watches[s.ns+"/"+s.pod] == s
	w.mu.RUnlock()
	if !active {
		return nil
	}
	if err := w.persistWatch(ctx, s); err != nil {
		return err
	}
	return w.collectDiff(ctx, s, false)
}

// The caller holds opMu. During stop, use the last known container layers.
func (w *Watcher) collectDiff(ctx context.Context, s *watchState, final bool) error {
	if err := w.flushPending(ctx, s); err != nil {
		return err
	}
	if w.client != nil && !final {
		upper, err := w.findAllUpperDirs(ctx, s.ns, s.pod)
		if err != nil {
			return fmt.Errorf("resolve container filesystem: %w", err)
		}
		if !reflect.DeepEqual(upper, s.upperDirs) {
			previous, previousDirs := s.upperDir, s.upperDirs
			names := make([]string, 0, len(upper))
			for name := range upper {
				names = append(names, name)
			}
			sort.Strings(names)
			w.mu.Lock()
			s.upperDir, s.upperDirs = upper[names[0]], upper
			w.mu.Unlock()
			if err := w.saveState(s); err != nil {
				w.mu.Lock()
				s.upperDir, s.upperDirs = previous, previousDirs
				w.mu.Unlock()
				return fmt.Errorf("persist changed container: %w", err)
			}
		}
	}
	prevSnap := w.copyLastSnap(s)
	var current []FileEntry
	var gaps []string
	var err error
	if len(s.upperDirs) > 0 {
		dirs := s.upperDirs
		if final {
			dirs = make(map[string]string)
			for name, dir := range s.upperDirs {
				if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
					gaps = append(gaps, "/containers/"+name)
				} else if err != nil {
					return err
				} else {
					dirs[name] = dir
				}
			}
		}
		var missing []string
		current, missing, err = w.snapContainersWithGapsCached(dirs, prevSnap)
		gaps = append(gaps, missing...)
	} else {
		current, gaps, err = w.snapDirWithGapsCached(s.upperDir, "", prevSnap)
		if final && errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	currentMap := mapEntriesByPath(current)

	if len(gaps) > 0 {
		log.Printf("[fswatch] %s/%s: %d inaccessible paths; preserving previous state", s.ns, s.pod, len(gaps))
		preserveInaccessible(currentMap, prevSnap, gaps)
	}
	// A stopped container is not evidence that its files were deleted. Retain
	// its previous snapshot until that container can be inspected again.
	if len(s.upperDirs) > 0 {
		for path, previous := range prevSnap {
			if !strings.HasPrefix(path, "/containers/") {
				continue
			}
			rest := strings.TrimPrefix(path, "/containers/")
			name, _, ok := strings.Cut(rest, "/")
			if ok {
				if _, running := s.upperDirs[name]; !running {
					currentMap[path] = previous
				}
			}
		}
	}
	diffs := buildDiffs(currentMap, prevSnap)
	if len(diffs) == 0 {
		if reflect.DeepEqual(prevSnap, currentMap) {
			return nil
		}
		previous := s.lastSnap
		w.storeLastSnap(s, currentMap)
		if err := w.saveState(s); err != nil {
			w.storeLastSnap(s, previous)
			return fmt.Errorf("persist updated baseline: %w", err)
		}
		log.Printf("[fswatch] %s/%s no changes (snap=%d files)", s.ns, s.pod, len(currentMap))
		return nil
	}
	log.Printf("[fswatch] %s/%s diff: %d changes", s.ns, s.pod, len(diffs))

	s.pending, s.pendingSnap = diffs, currentMap
	if err := w.saveState(s); err != nil {
		s.pending, s.pendingSnap = nil, nil
		return fmt.Errorf("persist pending changes: %w", err)
	}
	return w.flushPending(ctx, s)
}

func (w *Watcher) flushPending(ctx context.Context, s *watchState) error {
	if len(s.pending) == 0 {
		return nil
	}

	if err := w.insertDiffs(ctx, s, s.pending); err != nil {
		return err
	}
	previous, pending, pendingSnap := s.lastSnap, s.pending, s.pendingSnap
	w.storeLastSnap(s, pendingSnap)
	s.pending, s.pendingSnap = nil, nil
	if err := w.saveState(s); err != nil {
		w.storeLastSnap(s, previous)
		s.pending, s.pendingSnap = pending, pendingSnap
		return fmt.Errorf("persist acknowledged snapshot: %w", err)
	}

	return nil
}

func preserveInaccessible(current, previous map[string]FileEntry, gaps []string) {
	for path, entry := range previous {
		for _, gap := range gaps {
			if path == gap || strings.HasPrefix(path, strings.TrimSuffix(gap, "/")+"/") {
				if _, present := current[path]; !present {
					current[path] = entry
				}
				break
			}
		}
	}
}

func mapEntriesByPath(entries []FileEntry) map[string]FileEntry {
	currentMap := make(map[string]FileEntry, len(entries))
	for _, e := range entries {
		currentMap[e.Path] = e
	}
	return currentMap
}

func (w *Watcher) copyLastSnap(s *watchState) map[string]FileEntry {
	w.mu.RLock()
	defer w.mu.RUnlock()
	prevSnap := make(map[string]FileEntry, len(s.lastSnap))
	for k, v := range s.lastSnap {
		prevSnap[k] = v
	}
	return prevSnap
}

func buildDiffs(currentMap, prevSnap map[string]FileEntry) []FileEntry {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var diffs []FileEntry
	for path, cur := range currentMap {
		cur.SnappedAt = now
		if cur.Metadata != nil && cur.Metadata.Whiteout {
			prev, ok := prevSnap[path]
			if !ok || prev.Metadata == nil || !prev.Metadata.Whiteout {
				cur.Op = "deleted"
				diffs = append(diffs, cur)
			}
			continue
		}
		if cur.Metadata != nil && cur.Metadata.OverlayOpaque {
			prev, ok := prevSnap[path]
			if !ok || prev.Metadata == nil || !prev.Metadata.OverlayOpaque {
				e := cur
				e.Op = "opaque"
				diffs = append(diffs, e)
			}
		}
		if prev, ok := prevSnap[path]; !ok {
			cur.Op = "added"
			diffs = append(diffs, cur)
		} else if prev.SHA256 != cur.SHA256 || prev.Mtime != cur.Mtime || prev.Size != cur.Size || (prev.Metadata != nil && !reflect.DeepEqual(prev.Metadata, cur.Metadata)) {
			cur.Op = "modified"
			diffs = append(diffs, cur)
		}
	}
	for path, prev := range prevSnap {
		if _, ok := currentMap[path]; ok {
			continue
		}
		if prev.Metadata != nil && prev.Metadata.Whiteout {
			continue
		}
		diffs = append(diffs, FileEntry{
			Path:      path,
			Op:        "deleted",
			Size:      prev.Size,
			Mtime:     prev.Mtime,
			SnappedAt: now,
		})
	}
	return diffs
}

func (w *Watcher) storeLastSnap(s *watchState, currentMap map[string]FileEntry) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s.lastSnap = currentMap
}

func (w *Watcher) insertDiffs(ctx context.Context, s *watchState, diffs []FileEntry) error {
	if w.central == nil {
		return nil
	}
	iCtx, cancel := context.WithTimeout(ctx, pgOpTimeout)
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
	entries := make([]FileEntry, 0, len(s.lastSnap))
	for _, e := range s.lastSnap {
		entries = append(entries, e)
	}
	return entries
}

func trimRecentDiff(entries []FileEntry, cutoff time.Time) []FileEntry {
	out := entries[:0]
	for _, e := range entries {
		ts, err := time.Parse(time.RFC3339, e.SnappedAt)
		if err != nil || ts.After(cutoff) {
			out = append(out, e)
		}
	}
	return out
}

func validateTTL(entries []FileEntry) []FileEntry {
	return trimRecentDiff(entries, time.Now().Add(-fsTTL))
}
