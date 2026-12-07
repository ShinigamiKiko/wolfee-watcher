package store

import (
	"testing"

	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

func TestGetSinceReturnsNewEventsWhenCursorExceedsLocalSequence(t *testing.T) {
	store := New()
	store.Push(webhook.AuditEvent{ID: "after-restart"})

	page, err := store.GetSince("100")
	if err != nil {
		t.Fatalf("GetSince() error = %v", err)
	}
	if len(page.Events) != 1 || page.Events[0].ID != "after-restart" {
		t.Errorf("GetSince() events = %+v, want the new event after restart", page.Events)
	}
	if page.LastID != store.generation+":1" {
		t.Errorf("GetSince() lastId = %q, want %q", page.LastID, store.generation+":1")
	}

	next, err := store.GetSince(page.LastID)
	if err != nil {
		t.Fatalf("GetSince() with returned cursor error = %v", err)
	}
	if len(next.Events) != 0 {
		t.Errorf("GetSince() with returned cursor replayed %d event(s), want 0", len(next.Events))
	}
}

func TestEqualSequencesAcrossRestart(t *testing.T) {
	old, current := New(), New()
	old.Push(webhook.AuditEvent{ID: "old"})
	before, _ := old.GetSince("0")
	current.Push(webhook.AuditEvent{ID: "new"})
	after, _ := current.GetSince(before.LastID)
	if before.LastID == after.LastID || len(after.Events) != 1 || after.Events[0].ID != "new" {
		t.Fatal(before, after)
	}
	if next, _ := current.GetSince(after.LastID); len(next.Events) != 0 {
		t.Fatal(next)
	}
}
