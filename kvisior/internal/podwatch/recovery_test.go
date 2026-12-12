package podwatch

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/events"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
)

func TestReplayWatchBoundaries(t *testing.T) {
	m := New(nil, watchring.New(t.Context()))
	start := time.Now().Add(-time.Hour)
	m.watches["ns/pod"] = watchEntry{selection: store.PodWatchSelection{Syscalls: []string{"connect"}}, updatedAt: start}
	add := func(uid string, i int) {
		m.Add("ns", "pod", uid, events.Syscall, "connect", json.RawMessage(fmt.Sprintf(`{"id":%d,"containerId":"c"}`, i)), start.Add(time.Duration(i)*time.Second))
	}
	add("a", -1)
	add("a", 501)
	add("a", 501)
	if rows, _, _ := m.WatchHistory("ns", "pod", "a", ""); len(rows) != 1 {
		t.Fatalf("watch start or replay dedup failed: %d", len(rows))
	}
	for i := 500; i > 0; i-- {
		add("a", i)
	}
	rows, _, partial := m.WatchHistory("ns", "pod", "a", "")
	if len(rows) != 500 || !partial || string(rows[len(rows)-1]) != `{"id":501,"containerId":"c"}` {
		t.Fatal("lost latest call or truncation indicator")
	}
	add("b", 400)
	add("", 400)
	m.ClearEvents("ns", "pod", "a", "c")
	add("a", 300)
	add("", 300)
	if got := m.GetEvents("ns", "pod", "a", "c"); len(got) != 0 {
		t.Fatal("cleared records reappeared")
	}
	if got := m.GetEvents("ns", "pod", "b", "c"); len(got) != 1 {
		t.Fatal("removed unrelated UID")
	}
}
