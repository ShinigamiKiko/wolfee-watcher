package watcher

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestParseNewEventsDoesNotReplayAcceptedEvents(t *testing.T) {
	raw := mustRawEventLog(t, "2026-01-01T00:00:00Z", "10001")
	events, cursor := parseNewEvents(raw, "")
	if len(events) != 1 {
		t.Fatalf("initial parse returned %d events, want 1", len(events))
	}

	replayed, _ := parseNewEvents(raw, cursor)
	if len(replayed) != 0 {
		t.Fatalf("identical log replayed %d already accepted events, want 0", len(replayed))
	}
}

func TestParseNewEventsAcceptsDistinctEventAtCursorTimestamp(t *testing.T) {
	const timestamp = "2026-01-01T00:00:00Z"
	first := mustRawEventLine(t, timestamp, "10001")
	_, cursor := parseNewEvents(first, "")

	second := mustRawEventLine(t, timestamp, "10002")
	raw := joinRawLogLines(first, second)
	events, _ := parseNewEvents(raw, cursor)
	if len(events) != 1 {
		t.Fatalf("parse at the cursor timestamp returned %d events, want only the new event", len(events))
	}
	if events[0].SrcPort != "10002" {
		t.Fatalf("returned event source port = %q, want new event port %q", events[0].SrcPort, "10002")
	}
}

func TestParseNewEventsUsesCanonicalEventIdentity(t *testing.T) {
	first := mustRawEventLine(t, "2026-01-01T00:00:00Z", "10001")
	_, cursor := parseNewEvents(first, "")
	var fields map[string]interface{}
	if err := json.Unmarshal(first, &fields); err != nil {
		t.Fatalf("unmarshal test event: %v", err)
	}
	reformatted, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("remarshal test event: %v", err)
	}
	if bytes.Equal(first, reformatted) {
		t.Fatal("test event did not change its JSON representation")
	}

	events, _ := parseNewEvents(reformatted, cursor)
	if len(events) != 0 {
		t.Fatalf("reformatted copy of an accepted event was returned %d times, want 0", len(events))
	}
}

func TestParseNewEventsContinuesAfterOversizedLine(t *testing.T) {
	valid := mustRawEventLine(t, "2026-01-01T00:00:01Z", "10003")
	raw := make([]byte, 0, 16<<20+len(valid)+2)
	raw = append(raw, bytes.Repeat([]byte("x"), 16<<20+1)...)
	raw = append(raw, '\n')
	raw = append(raw, valid...)

	events, _ := parseNewEvents(raw, "")
	if len(events) != 1 {
		t.Fatalf("parse after an oversized line returned %d events, want the following valid event", len(events))
	}
	if events[0].SrcPort != "10003" {
		t.Fatalf("returned event source port = %q, want %q", events[0].SrcPort, "10003")
	}
}

func mustRawEventLog(t *testing.T, timestamp, srcPort string) []byte {
	t.Helper()
	return mustRawEventLine(t, timestamp, srcPort)
}

func mustRawEventLine(t *testing.T, timestamp, srcPort string) []byte {
	t.Helper()
	line, err := json.Marshal(rawEvent{
		Timestamp: timestamp,
		Server:    "ssh",
		SrcIP:     "192.0.2.10",
		SrcPort:   srcPort,
		DestIP:    "192.0.2.20",
		DestPort:  "22",
		Action:    "login",
		Status:    "success",
	})
	if err != nil {
		t.Fatalf("marshal test event: %v", err)
	}
	return line
}

func joinRawLogLines(lines ...[]byte) []byte {
	return bytes.Join(lines, []byte{'\n'})
}
