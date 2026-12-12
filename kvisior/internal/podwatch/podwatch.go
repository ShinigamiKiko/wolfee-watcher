package podwatch

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/events"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
)

type watchEntry struct {
	selection store.PodWatchSelection
	updatedAt time.Time
	cleared   map[string]time.Time
}

type Manager struct {
	mu        sync.RWMutex
	watches   map[string]watchEntry
	ring      *watchring.Ring
	store     *store.Scoped
	replaying bool
	partial   bool
	replayAt  time.Time
}

func New(st *store.Scoped, ring *watchring.Ring) *Manager {
	return &Manager{
		watches: make(map[string]watchEntry),
		ring:    ring,
		store:   st,
	}
}

func (m *Manager) Load(ctx context.Context) error {
	if m.store == nil {
		return nil
	}
	rows, err := m.store.ListPodWatches(ctx)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.watches = make(map[string]watchEntry, len(rows))
	for k, e := range rows {
		m.watches[k] = watchEntry{selection: e.PodWatchSelection, updatedAt: e.UpdatedAt, cleared: e.ClearedAt}
	}
	m.mu.Unlock()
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
	if !ok || !Matches(watch.selection, kind, name) || ts.Before(watch.updatedAt) {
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

func (m *Manager) SetReplayStatus(running, partial bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if running {
		m.replayAt = time.Now()
	}
	m.replaying, m.partial = running, partial
}

func (m *Manager) WatchHistory(ns, pod, podUID, containerID string) ([]json.RawMessage, bool, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	watch, ok := m.watches[ns+"/"+pod]
	if !ok {
		return nil, false, false
	}
	rows, truncated := m.ring.Read(ns, pod, podUID, containerID, watch.selection)
	recovering := !watch.updatedAt.After(m.replayAt) && time.Since(m.replayAt) < 24*time.Hour
	return rows, recovering && m.replaying, (recovering && m.partial) || truncated
}

func (m *Manager) ClearEvents(ns, pod, uid, containerID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ns + "/" + pod
	if watch, ok := m.watches[key]; ok {
		if watch.cleared == nil {
			watch.cleared = map[string]time.Time{}
		}
		now := time.Now()
		if uid != "" {
			watch.cleared["uid:"+uid] = now
		}
		if containerID != "" {
			watch.cleared["container:"+containerID] = now
		}
		m.watches[key] = watch
	}
	m.ring.Clear(ns, pod, uid, containerID)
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
	if err := m.store.SetPodWatch(ctx, ns, pod, selection); err != nil {
		return err
	}
	key := ns + "/" + pod
	m.mu.Lock()
	m.watches[key] = watchEntry{selection: cloneSelection(selection), updatedAt: time.Now()}
	m.mu.Unlock()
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
	if err := m.store.DeletePodWatch(ctx, ns, pod); err != nil {
		return err
	}
	key := ns + "/" + pod
	m.mu.Lock()
	delete(m.watches, key)
	m.mu.Unlock()
	return nil
}
