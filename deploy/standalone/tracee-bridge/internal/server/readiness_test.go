package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/tracee-bridge/internal/hub"
)

func TestBlockedQueueStopsReadinessOnly(t *testing.T) {
	s := &Server{hub: &hub.Hub{}, durableQueue: &alerts.PushQueue[[]queueItem]{}}
	for _, tc := range []struct {
		q     *alerts.QueueStats
		ready int
		state string
	}{
		{nil, 503, "starting"},
		{&alerts.QueueStats{Full: true}, 503, "blocked"},
		{&alerts.QueueStats{Error: "unavailable"}, 503, "blocked"},
		{&alerts.QueueStats{OldestAgeSeconds: 65}, 200, "degraded"},
		{&alerts.QueueStats{UsedBytes: 90, CapacityBytes: 100}, 200, "degraded"},
		{&alerts.QueueStats{}, 200, "ok"},
	} {
		s.queueHealth.Store(tc.q)
		ready, live := httptest.NewRecorder(), httptest.NewRecorder()
		s.handleReady(ready, nil)
		s.handleHealth(live, nil)
		var data map[string]any
		if err := json.Unmarshal(live.Body.Bytes(), &data); err != nil || live.Code != 200 || ready.Code != tc.ready || data["status"] != tc.state {
			t.Fatalf("want %s ready=%d; got %d/%d %s", tc.state, tc.ready, ready.Code, live.Code, live.Body)
		}
	}
}
func TestDeliverySample(t *testing.T) {
	if !deliverySample("000"+strings.Repeat("a", 61)) || deliverySample("000"+strings.Repeat("g", 61)) || deliverySample("") || deliverySample(strings.Repeat("a", 64)) {
		t.Fatal("expected only selected mapper IDs")
	}
}
