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

func TestJournalFiltersReplayByEventType(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	j := &typedReplayJournal{cancel: cancel}
	r := httptest.NewRequest("GET", "/v1/stream?types=sensor_snapshot", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	serveJournal(w, r, j)
	body := w.Body.String()
	if strings.Contains(body, "audit_event") {
		t.Fatalf("audit event leaked into sensor-only replay: %s", body)
	}
	if !strings.Contains(body, "sensor_snapshot") || !strings.Contains(body, "id: 2\n") {
		t.Fatalf("sensor snapshot missing from filtered replay: %s", body)
	}
}

type typedReplayJournal struct {
	cancel context.CancelFunc
}

func (*typedReplayJournal) AppendEvent(context.Context, Event) error { return nil }
func (j *typedReplayJournal) EventsAfter(context.Context, int64, int) ([]JournalEvent, error) {
	j.cancel()
	return []JournalEvent{
		{ID: 1, Event: Event{Type: "audit_event", Data: json.RawMessage(`{"id":"audit"}`)}},
		{ID: 2, Event: Event{Type: "sensor_snapshot", Data: json.RawMessage(`{"pods":[]}`)}},
	}, nil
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
