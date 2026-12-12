package hub

import (
	"context"
	"errors"
	"testing"
)

func TestHistoryWrapAndScope(t *testing.T) {
	h := &Hub{}
	for range int(streamMaxMem) {
		h.remember([]byte(`{"namespace":"other"}`))
	}
	h.remember([]byte(`{"id":"a","namespace":"test"}`))
	h.remember([]byte(`{"id":"b","namespace":"test"}`))
	h.remember([]byte(`{"id":"c","namespace":"other"}`))
	rows, more, err := h.GetWindowHistory(context.Background(), 1, 1, "test", "", "")
	if err != nil || !more || len(rows) != 1 || string(rows[0]) != `{"id":"b","namespace":"test"}` {
		t.Fatalf("rows %s, more %t, err %v", rows, more, err)
	}
	if got := h.getHistory(); len(got) != int(streamMaxMem) || string(got[len(got)-1]) != `{"id":"c","namespace":"other"}` {
		t.Fatal("history is out of order")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err = h.GetWindowHistory(ctx, 1, 1, "", "", ""); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestHistoryByteLimitAndEdgeMode(t *testing.T) {
	h := &Hub{}
	data := make([]byte, historyByteLimit/3+1)
	for i := byte(1); i <= 5; i++ {
		data[0] = i
		h.remember(data)
	}
	got := h.getHistory()
	if len(got) != 2 || got[0][0] != 4 || got[1][0] != 5 || h.historyBytes != 2*len(data) {
		t.Fatal("byte eviction lost ordering or retained old records")
	}
	edge := &Hub{historyDisabled: true}
	edge.remember(data)
	if edge.HistoryLen() != 0 || edge.memHistory != nil {
		t.Fatal("unexpected local edge history")
	}
}
