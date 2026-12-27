package watchring

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/events"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

const maxPerKey = 500
const retention = 24 * time.Hour
const maxPayloadBytes = 64 << 20

type entry struct {
	raw  json.RawMessage
	ts   time.Time
	hash [32]byte
}

type Ring struct {
	mu        sync.RWMutex
	bufs      map[string][]entry
	truncated map[string]time.Time
	bytes     int
}

func New(ctx context.Context) *Ring {
	r := &Ring{bufs: make(map[string][]entry), truncated: make(map[string]time.Time)}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				r.evict()
			}
		}
	}()
	return r
}

func (r *Ring) evict() {
	cutoff := time.Now().Add(-retention)
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, buf := range r.bufs {
		for len(buf) > 0 && buf[0].ts.Before(cutoff) {
			r.bytes -= len(buf[0].raw)
			buf[0] = entry{}
			buf = buf[1:]
		}
		if len(buf) == 0 {
			delete(r.bufs, key)
		} else {
			r.bufs[key] = buf
		}
	}
	for key, at := range r.truncated {
		if at.Before(cutoff) {
			delete(r.truncated, key)
		}
	}
}

func (r *Ring) Add(ns, pod, podUID string, kind events.Kind, name string, raw json.RawMessage, ts time.Time) {
	if ts.Before(time.Now().Add(-retention)) {
		return
	}
	key := ringKey(ns, pod, podUID, kind, name)
	hash := sha256.Sum256(raw)
	r.mu.Lock()
	defer r.mu.Unlock()
	buf := r.bufs[key]
	// Live delivery and replay can interleave and overlap. Never let a late
	// replay replace a newer entry, or consume capacity for a duplicate.
	i := sort.Search(len(buf), func(i int) bool { return !buf[i].ts.Before(ts) })
	for j := i; j < len(buf) && buf[j].ts.Equal(ts); j++ {
		if buf[j].hash == hash {
			return
		}
	}
	if len(raw) > maxPayloadBytes {
		r.truncated[key] = time.Now()
		return
	}
	if len(buf) >= maxPerKey {
		if ts.Before(buf[0].ts) {
			r.truncated[key] = time.Now()
			return
		}
		r.dropFront(key)
		i = max(0, i-1)
	}
	// Reserve space for current activity. A burst on one watch must not freeze
	// the global ring until entries age out. Late replays yield to newer data.
	for r.bytes+len(raw) > maxPayloadBytes {
		var oldestKey string
		for candidate, items := range r.bufs {
			if len(items) > 0 && (oldestKey == "" || items[0].ts.Before(r.bufs[oldestKey][0].ts)) {
				oldestKey = candidate
			}
		}
		if oldestKey == "" || ts.Before(r.bufs[oldestKey][0].ts) {
			r.truncated[key] = time.Now()
			return
		}
		r.dropFront(oldestKey)
		if oldestKey == key {
			i = max(0, i-1)
		}
	}
	buf = r.bufs[key]
	buf = append(buf, entry{})
	copy(buf[i+1:], buf[i:])
	buf[i] = entry{raw: append(json.RawMessage(nil), raw...), ts: ts, hash: hash}
	r.bytes += len(raw)
	r.bufs[key] = buf
}

func (r *Ring) dropFront(key string) {
	buf := r.bufs[key]
	r.truncated[key] = time.Now()
	r.bytes -= len(buf[0].raw)
	buf[0] = entry{}
	if len(buf) == 1 {
		delete(r.bufs, key)
	} else {
		r.bufs[key] = buf[1:]
	}
}

// Apply the persisted per-key boundaries as selections change or are
// reloaded. Dropped keys release capacity and cannot reappear on re-enable.
func (r *Ring) PruneSelection(ns, pod string, starts map[string]time.Time, cleared map[string]time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prefix := ns + "/" + pod + "/"
	for key, buf := range r.bufs {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		uid, selection, _ := strings.Cut(strings.TrimPrefix(key, prefix), "/")
		start, selected := starts[selection]
		kept := buf[:0]
		for _, e := range buf {
			cutoff := cleared["uid:"+uid]
			if uid == "" && len(cleared) > 0 {
				cutoff = cleared["container:"+rawContainerID(e.raw)]
			}
			if !selected || e.ts.Before(start) || !e.ts.After(cutoff) {
				r.bytes -= len(e.raw)
			} else {
				kept = append(kept, e)
			}
		}
		clear(buf[len(kept):])
		if len(kept) == 0 {
			delete(r.bufs, key)
		} else {
			r.bufs[key] = kept
		}
	}
	for key, at := range r.truncated {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		_, selection, _ := strings.Cut(strings.TrimPrefix(key, prefix), "/")
		if start, ok := starts[selection]; !ok || at.Before(start) {
			delete(r.truncated, key)
		}
	}
}

func (r *Ring) Clear(ns, pod, uid, containerID string) {
	r.ClearAt(ns, pod, uid, containerID, time.Now())
}

func containerFilter(first string, more []string) map[string]bool {
	ids := make(map[string]bool, 1+len(more))
	if first != "" {
		ids[first] = true
	}
	for _, id := range more {
		if id != "" {
			ids[id] = true
		}
	}
	return ids
}

// A new event can have arrived after the database cutoff but before the
// HTTP handler invokes this method. Keep it even in the same five-minute group.
func (r *Ring) ClearAt(ns, pod, uid, containerID string, at time.Time, additionalIDs ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prefix := ns + "/" + pod + "/"
	ids := containerFilter(containerID, additionalIDs)
	for key, buf := range r.bufs {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		recordUID, _, _ := strings.Cut(strings.TrimPrefix(key, prefix), "/")
		if recordUID != "" && recordUID != uid {
			continue
		}
		kept := buf[:0]
		for _, e := range buf {
			if !e.ts.After(at) && (recordUID != "" || ids[rawContainerID(e.raw)]) {
				r.bytes -= len(e.raw)
			} else {
				kept = append(kept, e)
			}
		}
		clear(buf[len(kept):])
		if len(kept) == 0 {
			delete(r.bufs, key)
		} else {
			r.bufs[key] = kept
		}
	}
	for key, when := range r.truncated {
		if uid != "" && strings.HasPrefix(key, prefix+uid+"/") && !when.After(at) {
			delete(r.truncated, key)
		}
	}
}

func (r *Ring) Get(ns, pod, podUID, containerID string, selection store.PodWatchSelection) []json.RawMessage {
	out, _ := r.Read(ns, pod, podUID, containerID, selection)
	return out
}

func (r *Ring) Read(ns, pod, podUID, containerID string, selection store.PodWatchSelection, additionalIDs ...string) ([]json.RawMessage, []string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := time.Now()
	cutoff := now.Add(-retention)
	ids := containerFilter(containerID, additionalIDs)
	var out []json.RawMessage
	var limited []string
	readKey := func(key string, filterContainers bool) {
		for _, e := range r.bufs[key] {
			if e.ts.After(cutoff) && !e.ts.After(now) && (!filterContainers || ids[rawContainerID(e.raw)]) {
				out = append(out, e.raw)
			}
		}
	}
	selection.Each(func(kind events.Kind, name string) {
		key := ringKey(ns, pod, podUID, kind, name)
		readKey(key, podUID == "" && len(ids) > 0)
		truncated := r.truncated[key].After(cutoff)
		if podUID != "" && len(ids) > 0 {
			fallback := ringKey(ns, pod, "", kind, name)
			readKey(fallback, true)
			truncated = truncated || r.truncated[fallback].After(cutoff)
		}
		if truncated {
			limited = append(limited, name)
		}
	})
	return out, limited
}

func rawContainerID(raw json.RawMessage) string {
	var ev struct {
		ID     string `json:"containerId"`
		Legacy string `json:"container_id"`
	}
	if json.Unmarshal(raw, &ev) != nil {
		return ""
	}
	if ev.ID != "" {
		return ev.ID
	}
	return ev.Legacy
}

func ringKey(ns, pod, podUID string, kind events.Kind, name string) string {
	return ns + "/" + pod + "/" + podUID + "/" + string(kind) + "/" + name
}
