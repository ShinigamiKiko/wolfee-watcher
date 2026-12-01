package hub

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

type replayJournal struct {
	requested int64
	cancel    context.CancelFunc
}

func (*replayJournal) AppendEvent(context.Context, Event) error { return nil }
func (j *replayJournal) EventsAfter(_ context.Context, after int64, _ int) ([]JournalEvent, error) {
	j.requested = after
	j.cancel()
	return []JournalEvent{{ID: after + 1, Event: Event{Type: "test", Data: json.RawMessage(`{"ok":true}`)}}}, nil
}

func TestJournalResumesFromLastEventID(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	j := &replayJournal{cancel: cancel}
	r := httptest.NewRequest("GET", "/v1/stream?since=12", nil).WithContext(ctx)
	r.Header.Set("Last-Event-ID", "42")
	w := httptest.NewRecorder()
	serveJournal(w, r, j)
	if j.requested != 42 || !strings.Contains(w.Body.String(), "id: 43\n") {
		t.Fatalf("wrong resume: cursor=%d body=%s", j.requested, w.Body.String())
	}
}
