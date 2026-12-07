package logtail

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestProbe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")

	if ok, detail := Probe(context.Background(), path); ok || !strings.Contains(detail, "does not exist") {
		t.Errorf("missing file: ok=%v detail=%q", ok, detail)
	}
	if ok, detail := Probe(context.Background(), dir); ok || !strings.Contains(detail, "directory") {
		t.Errorf("directory: ok=%v detail=%q", ok, detail)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, detail := Probe(context.Background(), path); ok || !strings.Contains(detail, "empty") {
		t.Errorf("empty file: ok=%v detail=%q", ok, detail)
	}
	if err := os.WriteFile(path, []byte("plain text log\nnot json at all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, detail := Probe(context.Background(), path); ok || !strings.Contains(detail, "not a Kubernetes audit record") {
		t.Errorf("foreign file: ok=%v detail=%q", ok, detail)
	}
	appendLine(t, path, line("create", "alice", "configmaps", "prod", "one", "", 201, "")+"\n")
	appendLine(t, path, strings.Replace(line("get", "alice", "pods", "prod", "two", "", 200, ""),
		`"annotations"`, `"stageTimestamp":"2026-10-01T10:00:00.000000Z","annotations"`, 1)+"\n")
	ok, detail := Probe(context.Background(), path)
	if !ok || !strings.Contains(detail, "is readable") || !strings.Contains(detail, "last record") {
		t.Errorf("audit log: ok=%v detail=%q", ok, detail)
	}
}

func TestProbeBudgetCancellationAndIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	appendLine(t, path, `{"kind":"Event","apiVersion":"v1"}`+"\n")
	if ok, _ := Probe(context.Background(), path); ok {
		t.Fatal("accepted core/v1 event as audit")
	}
	if err := os.Truncate(path, maxProbeBytes+probeTail); err != nil {
		t.Fatal(err)
	}
	if ok, msg := Probe(context.Background(), path); ok || !strings.Contains(msg, "inconclusive") {
		t.Fatal(ok, msg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, msg := Probe(ctx, path); ok || !strings.Contains(msg, "canceled") {
		t.Fatal(ok, msg)
	}
	if err := os.Truncate(path, 1); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if n, err := (probeReader{context.Background(), f}).ReadAt(make([]byte, 20), 0); n != 1 || err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatal(n, err)
	}
}

func TestNonRegularAuditPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := New(path, "", DefaultFilter(), nil).open(true); err == nil {
		t.Fatal("accepted FIFO")
	}
	if ok, _ := Probe(context.Background(), path); ok {
		t.Fatal("probed FIFO")
	}
}
