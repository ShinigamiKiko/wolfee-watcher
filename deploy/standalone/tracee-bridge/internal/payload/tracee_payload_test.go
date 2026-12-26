package payload

import (
	"strings"
	"testing"

	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func TestOpenResultAndHookOrigin(t *testing.T) {
	raw := `[
		{"eventName":"openat","returnValue":-13,"args":[{"name":"flags","value":0}]},
		{"eventName":"open","returnValue":0},
		{"eventName":"security_file_open","syscall":"openat","returnValue":0,
		 "args":[{"name":"pathname","value":"/etc/shadow"},{"name":"syscall_pathname","value":"shadow"}]}
	]`
	evs, err := ParseTraceePayloadStream(strings.NewReader(raw), 1024)
	if err != nil || len(evs) != 3 {
		t.Fatalf("parse open: %v, count %d", err, len(evs))
	}
	if mapper.Map(evs[0]).Args["returnValue"] != -13 || mapper.Map(evs[1]).Args["returnValue"] != 0 {
		t.Fatal("open result lost")
	}
	hook := mapper.Map(evs[2]).Args
	if hook["origin_syscall"] != "openat" || hook["syscall_pathname"] != "shadow" ||
		hook["pathname"] != "/etc/shadow" || hook["returnValue"] != nil {
		t.Fatalf("unexpected hook mapping: %+v", hook)
	}
}

func TestLinkatWatchPayload(t *testing.T) {
	const call = `{"eventName":"linkat","processName":"ln","args":[
		{"name":"olddirfd","type":"int32","value":-100},
		{"name":"oldpath","type":"string","value":"123"},
		{"name":"newdirfd","type":"int32","value":5},
		{"name":"newpath","type":"string","value":"my link"},
		{"name":"flags","type":"uint32","value":0}]`
	seen := map[string]bool{}
	for _, tc := range []struct {
		suffix string
		want   any
	}{
		{`,"returnValue":0}`, 0},
		{`,"returnValue":-17}`, -17},
		{`}`, nil},
	} {
		events, err := ParseTraceePayloadStream(strings.NewReader(call+tc.suffix), 1024)
		if err != nil || len(events) != 1 {
			t.Fatalf("parse linkat: %v, count %d", err, len(events))
		}
		ev := mapper.Map(events[0])
		if ev.Syscall != "linkat" || ev.Process != "ln" || ev.Execpath != "" ||
			ev.Args["oldpath"] != "123" || ev.Args["newpath"] != "my link" ||
			ev.Args["olddirfd"] != float64(-100) || ev.Args["newdirfd"] != float64(5) ||
			ev.Args["flags"] != float64(0) || ev.Args["returnValue"] != tc.want {
			t.Fatalf("unexpected linkat mapping: %+v", ev)
		}
		if !strings.Contains(ev.Cmdline, `"123" → "my link"`) || seen[ev.Cmdline] {
			t.Fatalf("missing paths or indistinguishable linkat results: %q", ev.Cmdline)
		}
		seen[ev.Cmdline] = true
	}
}

func TestParseTraceePayloadStream_Array(t *testing.T) {
	raw := `[{"timestamp":1,"eventName":"execve"},{"timestamp":2,"eventName":"connect"}]`
	evs, err := ParseTraceePayloadStream(strings.NewReader(raw), 1<<20)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(evs) != 2 {
		t.Fatalf("expected 2 events, got %d", len(evs))
	}
	if evs[0].EventName != "execve" || evs[1].EventName != "connect" {
		t.Fatalf("unexpected event names: %+v %+v", evs[0].EventName, evs[1].EventName)
	}
}

func TestParseTraceePayloadStream_Object(t *testing.T) {
	raw := `{"timestamp":1,"eventName":"openat"}`
	evs, err := ParseTraceePayloadStream(strings.NewReader(raw), 1<<20)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(evs) != 1 {
		t.Fatalf("expected 1 event, got %d", len(evs))
	}
	if evs[0].EventName != "openat" {
		t.Fatalf("unexpected event name: %s", evs[0].EventName)
	}
}

func TestParseTraceePayloadStream_Invalid(t *testing.T) {
	raw := `"not-json-object-or-array"`
	_, err := ParseTraceePayloadStream(strings.NewReader(raw), 1<<20)
	if err == nil {
		t.Fatal("expected error for invalid payload")
	}
}

func TestPayloadKeepsUnknownSourceFieldsAndRejectsTruncation(t *testing.T) {
	raw := `{"timestamp":1,"eventName":"connect","futureField":{"threadId":123}}`
	events, err := ParseTraceePayloadStream(strings.NewReader(raw), 1024)
	if err != nil || len(events) != 1 || !strings.Contains(string(events[0].Original), "futureField") {
		t.Fatal("source fields lost", err)
	}
	if _, err := ParseTraceePayloadStream(strings.NewReader(raw), 20); err == nil {
		t.Fatal("oversized input must not be partially acknowledged")
	}
	if _, err := ParseTraceePayloadStream(strings.NewReader(raw+` {}`), 1024); err == nil {
		t.Fatal("trailing payload must not be ignored")
	}
}
