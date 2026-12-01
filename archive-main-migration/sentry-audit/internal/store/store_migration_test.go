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
	if page.LastID != "1" {
		t.Errorf("GetSince() lastId = %q, want %q", page.LastID, "1")
	}

	next, err := store.GetSince(page.LastID)
	if err != nil {
		t.Fatalf("GetSince() with returned cursor error = %v", err)
	}
	if len(next.Events) != 0 {
		t.Errorf("GetSince() with returned cursor replayed %d event(s), want 0", len(next.Events))
	}
}
