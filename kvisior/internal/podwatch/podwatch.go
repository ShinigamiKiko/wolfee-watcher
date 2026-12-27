package podwatch

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/events"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
)

type watchEntry struct {
	selection store.PodWatchSelection
	updatedAt time.Time
	since     map[string]time.Time
	cleared   map[string]time.Time
}

type Manager struct {
	mu              sync.RWMutex
	watches         map[string]watchEntry
	ring            *watchring.Ring
	store           *store.Scoped
	replaying       bool
	uncoveredBefore time.Time
	replayGaps      map[string]time.Time
}

func New(st *store.Scoped, ring *watchring.Ring) *Manager {
	return &Manager{
		watches: make(map[string]watchEntry),
		ring:    ring,
		store:   st,
	}
}

func (m *Manager) applyLocked(key string, row store.PodWatchEntry) {
	selection := cloneSelection(row.PodWatchSelection)
	entry := watchEntry{selection: selection, updatedAt: row.UpdatedAt, since: map[string]time.Time{}, cleared: row.ClearedAt}
	selection.Each(func(kind events.Kind, name string) {
		k := store.WatchKey(kind, name)
		since := row.SinceByKey[k]
		if since.IsZero() {
			since = row.UpdatedAt
		}
		entry.since[k] = since
		if since.Before(entry.updatedAt) {
			entry.updatedAt = since
		}
	})
	ns, pod, _ := strings.Cut(key, "/")
	previous := m.watches[key]
	if !maps.EqualFunc(previous.since, entry.since, time.Time.Equal) || !maps.EqualFunc(previous.cleared, entry.cleared, time.Time.Equal) {
		m.ring.PruneSelection(ns, pod, entry.since, entry.cleared)
	}
	if len(entry.since) == 0 {
		delete(m.watches, key)
	} else {
		m.watches[key] = entry
	}
}

func (m *Manager) Load(ctx context.Context) error {
	if m.store == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rows, err := m.store.ListPodWatches(ctx)
	if err != nil {
		return err
	}
	for key := range m.watches {
		if _, ok := rows[key]; !ok {
			m.applyLocked(key, store.PodWatchEntry{})
		}
	}
	for key, row := range rows {
		m.applyLocked(key, row)
	}
	return nil
}

type WatchSnapshot struct {
	store.PodWatchSelection
	Since time.Time
}

func (m *Manager) Watches() map[string]WatchSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]WatchSnapshot, len(m.watches))
	for k, e := range m.watches {
		out[k] = WatchSnapshot{PodWatchSelection: cloneSelection(e.selection), Since: e.updatedAt}
	}
	return out
}

func (m *Manager) ShouldCapture(ns, pod string, kind events.Kind, name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := ns + "/" + pod
	selection := m.watches[key].selection
	return Matches(selection, kind, name)
}

func Matches(selection store.PodWatchSelection, kind events.Kind, name string) bool {
	var names []string
	switch kind {
	case events.LSMHook:
		names = selection.LSMHooks
	case events.Tracepoint:
		names = selection.Tracepoints
	default:
		names = selection.Syscalls
	}
	for _, selected := range names {
		if selected == name {
			return true
		}
	}
	return false
}

func (m *Manager) Add(ns, pod, podUID string, kind events.Kind, name string, raw json.RawMessage, ts time.Time) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	watch, ok := m.watches[ns+"/"+pod]
	start := watch.since[store.WatchKey(kind, name)]
	if start.IsZero() {
		start = watch.updatedAt
	}
	if !ok || !Matches(watch.selection, kind, name) || ts.Before(start) {
		return
	}
	if len(watch.cleared) > 0 {
		key := "uid:" + podUID
		if podUID == "" {
			var event struct {
				ID     string `json:"containerId"`
				Legacy string `json:"container_id"`
			}
			if json.Unmarshal(raw, &event) != nil {
				return
			}
			if event.ID == "" {
				event.ID = event.Legacy
			}
			key = "container:" + event.ID
		}
		if !ts.After(watch.cleared[key]) {
			return
		}
	}
	m.ring.Add(ns, pod, podUID, kind, name, raw, ts)
}

func (m *Manager) GetEvents(ns, pod, podUID, containerID string) []json.RawMessage {
	rows, _, _ := m.WatchHistory(ns, pod, podUID, containerID)
	return rows
}

// Replay covers a contiguous suffix. A zero boundary means all requested
// records were visited. Gaps from invalid records are scoped to their pod.
func (m *Manager) SetReplayCoverage(running bool, before time.Time, gaps map[string]time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.replaying, m.uncoveredBefore, m.replayGaps = running, before, maps.Clone(gaps)
}

type History struct {
	Events    []json.RawMessage `json:"events"`
	Replaying bool              `json:"replaying"`
	Partial   bool              `json:"partial"`
	Missing   []string          `json:"missing,omitempty"`
	Limited   []string          `json:"limited,omitempty"`
}

func (m *Manager) WatchHistory(ns, pod, podUID, containerID string, additionalIDs ...string) ([]json.RawMessage, bool, bool) {
	h := m.History(ns, pod, podUID, containerID, additionalIDs...)
	return h.Events, h.Replaying, h.Partial
}

func (m *Manager) History(ns, pod, podUID, containerID string, additionalIDs ...string) History {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var h History
	key := ns + "/" + pod
	watch, ok := m.watches[key]
	if !ok {
		return h
	}
	h.Events, h.Limited = m.ring.Read(ns, pod, podUID, containerID, watch.selection, additionalIDs...)
	// Older selections on the same pod must not taint newly enabled calls.
	boundary := m.uncoveredBefore
	for _, gap := range []time.Time{m.replayGaps[key], m.replayGaps[""]} {
		if gap.After(boundary) {
			boundary = gap
		}
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	if podUID != "" && watch.cleared["uid:"+podUID].After(cutoff) {
		cutoff = watch.cleared["uid:"+podUID]
	}
	if boundary.After(cutoff) {
		watch.selection.Each(func(kind events.Kind, name string) {
			start := watch.since[store.WatchKey(kind, name)]
			if start.IsZero() {
				start = watch.updatedAt
			}
			if start.Before(boundary) {
				if m.replaying {
					h.Replaying = true
				} else {
					h.Missing = append(h.Missing, name)
				}
			}
		})
	}
	h.Partial = len(h.Missing) > 0 || len(h.Limited) > 0
	return h
}

func (m *Manager) ClearEvents(ns, pod, uid, containerID string) {
	m.ClearEventsAt(ns, pod, uid, containerID, time.Now())
}

func (m *Manager) ClearEventsAt(ns, pod, uid, containerID string, at time.Time, additionalIDs ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ns + "/" + pod
	if watch, ok := m.watches[key]; ok {
		if watch.cleared == nil {
			watch.cleared = map[string]time.Time{}
		}
		mark := func(key string) {
			if watch.cleared[key].Before(at) {
				watch.cleared[key] = at
			}
		}
		if uid != "" {
			mark("uid:" + uid)
		}
		for _, id := range append([]string{containerID}, additionalIDs...) {
			if id != "" {
				mark("container:" + id)
			}
		}
		m.watches[key] = watch
	}
	m.ring.ClearAt(ns, pod, uid, containerID, at, additionalIDs...)
}

func (m *Manager) GetWatch(ctx context.Context, ns, pod string) (store.PodWatchSelection, error) {
	if m.store == nil {
		return store.PodWatchSelection{}, nil
	}
	return m.store.GetPodWatch(ctx, ns, pod)
}

func (m *Manager) SetWatch(ctx context.Context, ns, pod string, selection store.PodWatchSelection) error {
	if m.store == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	row, err := m.store.UpdatePodWatch(ctx, ns, pod, selection)
	if err != nil {
		return err
	}
	m.applyLocked(ns+"/"+pod, row)
	return nil
}

func cloneSelection(in store.PodWatchSelection) store.PodWatchSelection {
	return store.PodWatchSelection{
		Syscalls:    append([]string(nil), in.Syscalls...),
		LSMHooks:    append([]string(nil), in.LSMHooks...),
		Tracepoints: append([]string(nil), in.Tracepoints...),
	}
}

func (m *Manager) DeleteWatch(ctx context.Context, ns, pod string) error {
	if m.store == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.store.DeletePodWatch(ctx, ns, pod); err != nil {
		return err
	}
	m.applyLocked(ns+"/"+pod, store.PodWatchEntry{})
	return nil
}
