package watcher

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestKvisiorForwarderSplitsBatchToByteBudget(t *testing.T) {
	var bodies [][]byte
	forwarder := newCapturingForwarder(&bodies)
	batch := []json.RawMessage{
		forwarderTestEvent(8 << 20),
		forwarderTestEvent(8 << 20),
	}

	if ok := forwarder.deliverBatch(context.Background(), batch); !ok {
		t.Fatal("deliverBatch failed with a successful test receiver")
	}
	if len(bodies) != 2 {
		t.Fatalf("deliverBatch sent %d requests, want 2 byte-bounded requests", len(bodies))
	}
	totalEvents := 0
	for i, body := range bodies {
		if len(body) > 16<<20 {
			t.Errorf("request %d contains %d bytes, over the 16 MiB Kvisior limit", i, len(body))
		}
		var payload struct {
			Events []json.RawMessage `json:"events"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("request %d is invalid JSON: %v", i, err)
		}
		totalEvents += len(payload.Events)
	}
	if totalEvents != len(batch) {
		t.Fatalf("requests carried %d events, want %d", totalEvents, len(batch))
	}
}

func TestKvisiorForwarderBudgetsEscapedJSONSize(t *testing.T) {
	var bodies [][]byte
	forwarder := newCapturingForwarder(&bodies)
	batch := []json.RawMessage{
		forwarderRawEventWithEscapes(1 << 20),
		forwarderRawEventWithEscapes(1 << 20),
		forwarderRawEventWithEscapes(1 << 20),
	}

	if ok := forwarder.deliverBatch(context.Background(), batch); !ok {
		t.Fatal("deliverBatch failed with a successful test receiver")
	}
	totalEvents := 0
	for i, body := range bodies {
		if len(body) > 16<<20 {
			t.Errorf("request %d contains %d escaped bytes, over the 16 MiB Kvisior limit", i, len(body))
		}
		var payload struct {
			Events []json.RawMessage `json:"events"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("request %d is invalid JSON: %v", i, err)
		}
		totalEvents += len(payload.Events)
	}
	if totalEvents != len(batch) {
		t.Fatalf("requests carried %d events, want %d", totalEvents, len(batch))
	}
}

func TestKvisiorForwarderRejectsOversizedSingleEvent(t *testing.T) {
	var bodies [][]byte
	forwarder := newCapturingForwarder(&bodies)
	if ok := forwarder.deliverBatch(context.Background(), []json.RawMessage{forwarderTestEvent(16 << 20)}); ok {
		t.Fatal("deliverBatch accepted a single event that cannot fit the Kvisior limit")
	}
	if len(bodies) != 0 {
		t.Fatalf("deliverBatch sent %d oversized requests, want 0", len(bodies))
	}
}

func forwarderTestEvent(dataSize int) json.RawMessage {
	event, err := json.Marshal(map[string]string{"data": strings.Repeat("x", dataSize)})
	if err != nil {
		panic(err)
	}
	return event
}

func forwarderRawEventWithEscapes(dataSize int) json.RawMessage {
	return json.RawMessage(`{"data":"` + strings.Repeat("<", dataSize) + `"}`)
}

func newCapturingForwarder(bodies *[][]byte) *kvisiorForwarder {
	return &kvisiorForwarder{
		pushURL: "http://kvisior.test/internal/push/honeypot",
		client: &http.Client{Transport: watcherRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			body, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			*bodies = append(*bodies, body)
			return watcherTestResponse(req, http.StatusOK, "application/json", io.NopCloser(strings.NewReader("{}"))), nil
		})},
	}
}
