package podwatch

import (
	"encoding/json"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/kvisior/internal/events"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
	"os"
	"testing"
	"time"
)

func TestWatchContinuousKeysAndClearAt(t *testing.T) {
	m := New(nil, watchring.New(t.Context()))
	start := time.Now().Add(-time.Hour)
	later := start.Add(time.Minute)
	selection := func(names ...string) store.PodWatchEntry {
		return store.PodWatchEntry{PodWatchSelection: store.PodWatchSelection{Syscalls: names}, UpdatedAt: later, SinceByKey: map[string]time.Time{"syscall/open": start}}
	}
	m.applyLocked("n/p", selection("open", "read"))
	add := func(name string, ts time.Time) {
		m.Add("n", "p", "uid", events.Syscall, name, json.RawMessage(fmt.Sprintf(`{"ts":%d}`, ts.Unix())), ts)
	}
	add("open", start)
	add("read", start)
	add("read", later)
	if got := m.GetEvents("n", "p", "uid", ""); len(got) != 2 {
		t.Fatalf("before edit: %d", len(got))
	}
	m.applyLocked("n/p", selection("open"))
	add("read", later)
	entry := selection("open", "read")
	entry.UpdatedAt = later.Add(time.Minute)
	m.applyLocked("n/p", entry)
	add("read", later)
	if got := m.GetEvents("n", "p", "uid", ""); len(got) != 1 {
		t.Fatalf("re-enabled key included old history: %d", len(got))
	}
	if got := m.Watches()["n/p"].Since; !got.Equal(start) {
		t.Fatal(got)
	}
	add("open", later.Add(time.Second))
	m.ClearEventsAt("n", "p", "uid", "", later)
	add("open", later)
	if got := m.GetEvents("n", "p", "uid", ""); len(got) != 1 {
		t.Fatalf("clear boundary: %d", len(got))
	}
}

func TestWatchSettingsSurviveReload(t *testing.T) {
	dsn := os.Getenv("AUDIT_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable migrated PostgreSQL")
	}
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	st, err := store.NewFromPool(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	cluster := fmt.Sprintf("watch-edit-%d", time.Now().UnixNano())
	if err := st.EnsureCluster(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	c := st.Cluster(cluster)
	m := New(c, watchring.New(ctx))
	set := func(keys ...string) {
		t.Helper()
		if err := m.SetWatch(ctx, "n", "p", store.PodWatchSelection{Syscalls: keys}); err != nil {
			t.Fatal(err)
		}
	}
	set("open", "read")
	start := m.Watches()["n/p"].Since
	deleted, err := c.DeletePodEvents(ctx, "n", "p", "one", "c1", "c2")
	if err != nil {
		t.Fatal(err)
	}
	m.ClearEventsAt("n", "p", "one", "c1", deleted.ClearedAt, "c2")
	set("open")
	set("open", "read")
	restored := New(c, watchring.New(ctx))
	if err := restored.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := restored.Watches()["n/p"].Since; !got.Equal(start) {
		t.Fatalf("earliest=%v start=%v", got, start)
	}
	add := func(uid, key string) {
		restored.Add("n", "p", uid, events.Syscall, key, json.RawMessage(`{"containerId":"c2"}`), start)
	}
	add("one", "open")
	add("", "open")
	add("two", "open")
	add("two", "read")
	if rows, _, _ := restored.WatchHistory("n", "p", "one", "c1", "c2"); len(rows) != 0 {
		t.Fatal("clear cutoff lost")
	}
	if rows, _, _ := restored.WatchHistory("n", "p", "two", "c3"); len(rows) != 1 {
		t.Fatalf("unexpected surviving history: %d", len(rows))
	}
}
