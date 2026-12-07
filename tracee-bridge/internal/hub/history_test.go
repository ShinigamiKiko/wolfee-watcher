package hub

import (
	"context"
	"errors"
	"testing"
)

func TestHistoryWrapAndFilteredLimit(t *testing.T) {
	h := &Hub{}
	for range int(streamMaxMem) {
		h.remember([]byte(`{"namespace":"other"}`))
	}
	h.remember([]byte(`{"id":7,"namespace":"target"}`))
	h.remember([]byte(`{"id":8,"namespace":"target"}`))
	data := []byte(`{"id":9,"namespace":"other"}`)
	h.remember(data)
	data[0] = 'x'
	recent, last := h.RecentEvents(2)
	if h.HistoryLen() != int(streamMaxMem) || len(recent) != 2 || string(recent[0]) != `{"id":8,"namespace":"target"}` || last != "9" {
		t.Fatalf("recent=%s last=%s", recent, last)
	}
	rows, truncated, err := h.GetWindowHistory(context.Background(), 6, 1, HistoryFilter{Namespace: "target"})
	if err != nil || !truncated || len(rows) != 1 || string(rows[0]) != string(recent[0]) {
		t.Fatalf("filtered=%s truncated=%t err=%v", rows, truncated, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err = h.GetWindowHistory(ctx, 6, 1, HistoryFilter{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled history: %v", err)
	}
}
