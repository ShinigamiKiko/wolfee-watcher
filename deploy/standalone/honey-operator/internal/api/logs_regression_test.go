package api

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestParseLogsContinuesAfterOversizedLine(t *testing.T) {
	valid, err := json.Marshal(HoneypotEvent{
		Timestamp: "2026-01-01T00:00:00Z",
		Server:    "ssh",
		SrcIP:     "192.0.2.10",
		SrcPort:   "10001",
		DestIP:    "192.0.2.20",
		DestPort:  "22",
		Action:    "login",
		Status:    "success",
	})
	if err != nil {
		t.Fatalf("marshal test event: %v", err)
	}

	raw := make([]byte, 0, 64*1024+len(valid)+2)
	raw = append(raw, bytes.Repeat([]byte("x"), 64*1024+1)...)
	raw = append(raw, '\n')
	raw = append(raw, valid...)

	events := ParseLogs(raw)
	if len(events) != 1 {
		t.Fatalf("ParseLogs after a line larger than 64 KiB returned %d events, want the following valid event", len(events))
	}
	if events[0].SrcPort != "10001" {
		t.Fatalf("returned event source port = %q, want %q", events[0].SrcPort, "10001")
	}
}
