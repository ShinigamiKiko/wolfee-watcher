package hub

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

type latestReplayJournal struct {
	cancel context.CancelFunc
}

func (*latestReplayJournal) AppendEvent(context.Context, Event) error { return nil }
func (j *latestReplayJournal) EventsAfter(_ context.Context, after int64, _ int) ([]JournalEvent, error) {
	if after >= 2 {
		j.cancel()
		return nil, nil
	}
	return []JournalEvent{
		{ID: 1, Event: Event{Type: "sensor_snapshot", Data: json.RawMessage(`{"version":"old"}`)}},
		{ID: 2, Event: Event{Type: "sensor_snapshot", Data: json.RawMessage(`{"version":"new"}`)}},
	}, nil
}
func (*latestReplayJournal) LatestEvent(context.Context, string) (*JournalEvent, error) {
	return &JournalEvent{ID: 2, Event: Event{Type: "sensor_snapshot", Data: json.RawMessage(`{"version":"new"}`)}}, nil
}

func TestJournalLatestModeReplaysOnlyNewestSnapshot(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	j := &latestReplayJournal{cancel: cancel}
	r := httptest.NewRequest("GET", "/v1/stream?types=sensor_snapshot&latest=1", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	serveJournal(w, r, j)
	body := w.Body.String()
	if strings.Contains(body, `"version":"old"`) || strings.Contains(body, "id: 1\n") {
		t.Fatalf("old snapshot included in latest-only replay: %s", body)
	}
	if strings.Count(body, "sensor_snapshot") != 1 || !strings.Contains(body, `"version":"new"`) {
		t.Fatalf("latest snapshot was not delivered exactly once: %s", body)
	}
}
