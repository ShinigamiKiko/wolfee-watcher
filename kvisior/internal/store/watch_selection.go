package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wolfee-watcher/kvisior/internal/events"
)

func decodePodWatch(raw string, updated time.Time) (PodWatchEntry, error) {
	var entry PodWatchEntry
	var err error
	if len(raw) > 0 && raw[0] == '[' {
		err = json.Unmarshal([]byte(raw), &entry.Syscalls)
	} else {
		err = json.Unmarshal([]byte(raw), &entry)
	}
	entry.UpdatedAt = updated
	return entry, err
}

func (s PodWatchSelection) Each(fn func(kind events.Kind, name string)) {
	for _, name := range s.Syscalls {
		fn(events.Syscall, name)
	}
	for _, name := range s.LSMHooks {
		fn(events.LSMHook, name)
	}
	for _, name := range s.Tracepoints {
		fn(events.Tracepoint, name)
	}
}

func WatchKey(kind events.Kind, name string) string { return string(kind) + "/" + name }

// A legacy selection has one updated_at for every key. Once changed, preserve
// each continuously enabled key's start and forget disabled keys entirely.
func nextPodWatch(old PodWatchEntry, selection PodWatchSelection, now time.Time) PodWatchEntry {
	enabled := map[string]time.Time{}
	old.Each(func(kind events.Kind, name string) {
		key := WatchKey(kind, name)
		since := old.SinceByKey[key]
		if since.IsZero() {
			since = old.UpdatedAt
		}
		enabled[key] = since
	})
	next := PodWatchEntry{PodWatchSelection: selection, UpdatedAt: now, SinceByKey: map[string]time.Time{}, ClearedAt: old.ClearedAt}
	selection.Each(func(kind events.Kind, name string) {
		key := WatchKey(kind, name)
		start := enabled[key]
		if start.IsZero() {
			start = now
		}
		next.SinceByKey[key] = start
	})
	return next
}

func (c *Scoped) UpdatePodWatch(ctx context.Context, ns, pod string, selection PodWatchSelection) (PodWatchEntry, error) {
	var entry PodWatchEntry
	err := pgx.BeginFunc(ctx, c.s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", forensicClearLock(c.id, ns, pod)); err != nil {
			return err
		}
		key := ns + "/" + pod
		var raw string
		var updated, now time.Time
		var old PodWatchEntry
		err := tx.QueryRow(ctx, `SELECT syscalls,updated_at FROM pod_syscall_watches WHERE cluster_id=$1 AND pod_key=$2 FOR UPDATE`, c.id, key).Scan(&raw, &updated)
		if err == nil {
			old, err = decodePodWatch(raw, updated)
			if err != nil {
				return err
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		entry = nextPodWatch(old, selection, now)
		data, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO pod_syscall_watches(cluster_id,pod_key,namespace,pod,syscalls,updated_at)
   VALUES($1,$2,$3,$4,$5,$6)
   ON CONFLICT(cluster_id,pod_key) DO UPDATE SET syscalls=EXCLUDED.syscalls,updated_at=EXCLUDED.updated_at`, c.id, key, ns, pod, string(data), now)
		return err
	})
	return entry, err
}
