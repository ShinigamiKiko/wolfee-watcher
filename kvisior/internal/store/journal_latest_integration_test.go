package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/wolfee-watcher/kvisior/internal/hub"
)

func TestLatestEventReturnsNewestMatchingKind(t *testing.T) {
	s, marker := forensicIndexTestStore(t)
	ctx := context.Background()
	defer s.pool.Exec(ctx, `DELETE FROM ui_event_journal WHERE data->>'testMarker'=$1`, marker)
	for _, version := range []string{"old", "new"} {
		data := json.RawMessage(fmt.Sprintf(`{"testMarker":%q,"version":%q}`, marker, version))
		if err := s.AppendEvent(ctx, hub.Event{Type: "sensor_snapshot", Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	latest, err := s.LatestEvent(ctx, "sensor_snapshot")
	if err != nil {
		t.Fatal(err)
	}
	if latest == nil {
		t.Fatal("latest event is missing")
	}
	var payload struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(latest.Event.Data, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Version != "new" {
		t.Fatalf("wrong latest event: %+v", latest)
	}
}
