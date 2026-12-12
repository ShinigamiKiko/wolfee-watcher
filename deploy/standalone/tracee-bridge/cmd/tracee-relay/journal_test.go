//go:build linux

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/wolfee-watcher/pkg/alerts"
)

func TestRelayRestartReplaysInFlightRecordsAndIsolatesTornTail(t *testing.T) {
	base := t.TempDir()
	var got []json.RawMessage
	var bad string
	push := func(batch []json.RawMessage) error { got = append(got, batch...); return nil }
	quarantine := func(raw []byte, reason string) error { bad = string(raw); return nil }
	open := func() *captureJournal {
		j, err := openCaptureJournal(context.Background(), base, push, quarantine)
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	j := open()
	if err := j.appendLine([]byte(`{"id":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := openCaptureJournal(context.Background(), base, push, quarantine); err == nil {
		t.Fatal("second relay should not claim a live journal")
	}
	if _, err := j.file.WriteAt([]byte(`{"id":`), j.offset); err != nil {
		t.Fatal(err)
	}
	// Simulate process death before the normal flush.
	j.file.Close()
	open().file.Close()
	open().file.Close()
	if len(got) != 1 || string(got[0]) != `{"id":1}` || bad != `{"id":` {
		t.Fatalf("replayed=%s quarantined=%q", got, bad)
	}
}
func TestQuarantineRetriesCountOnceAndRespectCap(t *testing.T) {
	base := t.TempDir()
	for i := 0; i < 2; i++ {
		if err := quarantineRecord(base, []byte("bad"), "invalid_json"); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(base, "tracee-quarantine")
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("files %v err %v", files, err)
	}
	if err = os.Truncate(filepath.Join(dir, files[0].Name()), 64<<20); err != nil {
		t.Fatal(err)
	}
	if err = quarantineRecord(base, []byte("reserve"), "invalid_json"); err != nil {
		t.Fatalf("reserve not available: %v", err)
	}
	if err = os.Truncate(filepath.Join(dir, files[0].Name()), alerts.QuarantineCapacity); err != nil {
		t.Fatal(err)
	}
	if quarantineRecord(base, []byte("next"), "invalid_json") == nil {
		t.Fatal("over-budget record incorrectly acknowledged")
	}
}
