package podwatch

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/events"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
)

func TestCoverageBySelectionAndClear(t *testing.T) {
	m := New(nil, watchring.New(t.Context()))
	now := time.Now()
	start := now.Add(-time.Hour)
	sel := store.PodWatchEntry{UpdatedAt: now, PodWatchSelection: store.PodWatchSelection{Syscalls: []string{"mmap"}, LSMHooks: []string{"security_file_permission"}}, SinceByKey: map[string]time.Time{"syscall/mmap": start}}
	for _, p := range []string{"n/p", "n/other"} {
		m.applyLocked(p, sel)
	}
	read := func() History { return m.History("n", "p", "uid", "") }
	m.SetReplayCoverage(true, now.Add(-time.Minute), nil)
	if h := read(); !h.Replaying || h.Partial {
		t.Fatalf("busy: %+v", h)
	}
	m.SetReplayCoverage(false, time.Time{}, map[string]time.Time{"n/p": now.Add(-time.Minute)})
	if h := read(); !h.Partial || h.Replaying || !slices.Equal(h.Missing, []string{"mmap"}) {
		t.Fatalf("gap: %+v", h)
	}
	if m.History("n", "other", "uid", "").Partial {
		t.Fatal("gap bled into another pod")
	}
	m.ClearEvents("n", "p", "uid", "")
	if read().Partial {
		t.Fatal("warning survived clearing this UID")
	}
	if !m.History("n", "p", "other", "").Partial {
		t.Fatal("cleared unrelated UID")
	}
	m.SetReplayCoverage(false, time.Time{}, nil)
	for i := 0; i < 501; i++ {
		m.Add("n", "p", "other", events.Syscall, "mmap", []byte(fmt.Sprintf(`{"i":%d}`, i)), start.Add(time.Duration(i)*time.Second))
	}
	h := m.History("n", "p", "other", "")
	if !h.Partial || !slices.Equal(h.Limited, []string{"mmap"}) || len(h.Missing) != 0 {
		t.Fatal("ring limit must be distinct from replay failure")
	}
}
