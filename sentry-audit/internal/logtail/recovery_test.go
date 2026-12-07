package logtail

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

func step(t *testing.T, tail *Tailer) error {
	t.Helper()
	err := tail.drain(context.Background())
	for err == nil && tail.rotated() {
		if err = tail.drain(context.Background()); err != nil {
			break
		}
		if openErr := tail.open(false); openErr != nil {
			t.Fatal(openErr)
		}
		err = tail.drain(context.Background())
	}
	return err
}

func record(name string) string {
	return line("create", "alice", "configmaps", "prod", name, "", 201, "") + "\n"
}

func TestParseConnectStageAndFailedRequests(t *testing.T) {
	f := DefaultFilter()
	started := strings.Replace(line("get", "a.sokolov", "pods", "prod", "p1", "exec", 101,
		`"k8sevents.wolfee-watcher.io/event-id":"uid-9"`), `"stage":"ResponseComplete"`, `"stage":"ResponseStarted"`, 1)
	rec, ok := f.Parse([]byte(started))
	if !ok || rec.EventUID != "uid-9" || rec.Event.Kind != webhook.EventKindExec || !rec.Event.Allowed {
		t.Fatalf("an exec session must be reported when it starts: ok=%v rec=%+v", ok, rec)
	}
	listStarted := strings.Replace(line("list", "a.sokolov", "pods", "prod", "", "", 200, ""),
		`"stage":"ResponseComplete"`, `"stage":"ResponseStarted"`, 1)
	if _, ok := f.Parse([]byte(listStarted)); ok {
		t.Error("ResponseStarted is taken only for exec, attach and port-forward")
	}
	for _, code := range []int{404, 409, 422, 500} {
		if _, ok := f.Parse([]byte(line("delete", "a.sokolov", "secrets", "prod", "nosuch", "", code, ""))); ok {
			t.Errorf("a write that failed with %d must not become a standalone event", code)
		}
	}
	denied, ok := f.Parse([]byte(line("delete", "a.sokolov", "secrets", "prod", "db", "", 403, "")))
	if !ok || denied.Event.Allowed {
		t.Errorf("a denied request is kept and marked: ok=%v allowed=%v", ok, denied.Event.Allowed)
	}
	failed, ok := f.Parse([]byte(line("create", "a.sokolov", "pods", "prod", "p", "", 409,
		`"policyeval.wolfee-watcher.io/event-id":"uid-3"`)))
	if !ok || failed.Event.Allowed {
		t.Errorf("the verdict of an admitted request that failed must reach kvisior: ok=%v allowed=%v", ok, failed.Event.Allowed)
	}
	if _, ok := f.Parse([]byte(line("list", "system:admin", "pods", "prod", "", "", 200, ""))); !ok {
		t.Error("system:admin is a person; its reads are kept")
	}
}

func TestEveryRotatedFileIsRecoveredAfterOutage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, "")
	var down atomic.Bool
	down.Store(true)
	c := &collector{}
	tail := New(path, dir, DefaultFilter(), func(ctx context.Context, r []Record) error {
		if down.Load() {
			return errors.New("kvisior down")
		}
		return c.sink(ctx, r)
	})
	if err := tail.open(true); err != nil {
		t.Fatal(err)
	}
	defer func() { tail.file.Close() }()
	appendLine(t, path, record("a1"))
	_ = step(t, tail)
	for i, name := range []string{"b1", "c1", "d1"} {
		// Model a writer that increments its backup number after each rotation.
		rotated := fmt.Sprintf("%s.%d", path, i+1)
		stamp := time.Unix(1_700_000_000+int64(i), 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, rotated); err != nil {
			t.Fatal(err)
		}
		appendLine(t, path, record(name))
		_ = step(t, tail)
	}
	down.Store(false)
	if err := step(t, tail); err != nil {
		t.Fatal(err)
	}
	if c.names() != "a1,b1,c1,d1" {
		t.Fatalf("delivered %q after an outage across three rotations", c.names())
	}
}

func TestEveryRotatedFileIsRecoveredAfterRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, record("seen"))
	old := New(path, dir, DefaultFilter(), func(context.Context, []Record) error { return nil })
	if err := old.open(true); err != nil {
		t.Fatal(err)
	}
	old.saveCheckpoint(true)
	old.file.Close()
	appendLine(t, path, record("a-tail"))
	for i, name := range []string{"b1", "c1"} {
		// Model a writer that increments its backup number after each rotation.
		rotated := fmt.Sprintf("%s.%d", path, i+1)
		stamp := time.Unix(1_700_000_000+int64(i), 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, rotated); err != nil {
			t.Fatal(err)
		}
		appendLine(t, path, record(name))
	}
	c := &collector{}
	restarted := New(path, dir, DefaultFilter(), c.sink)
	if err := restarted.open(true); err != nil {
		t.Fatal(err)
	}
	defer func() { restarted.file.Close() }()
	if err := step(t, restarted); err != nil {
		t.Fatal(err)
	}
	if c.names() != "a-tail,b1,c1" {
		t.Fatalf("recovered %q after a restart across two rotations", c.names())
	}
}

func TestRecovery_CheckpointedFileGone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, record("seen"))
	old := New(path, dir, DefaultFilter(), func(context.Context, []Record) error { return nil })
	if err := old.open(true); err != nil {
		t.Fatal(err)
	}
	old.saveCheckpoint(true)
	old.file.Close()
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	appendLine(t, path, record("b1"))
	if err := os.Rename(path, path+".2"); err != nil {
		t.Fatal(err)
	}
	appendLine(t, path, record("c1"))
	if err := os.Remove(path + ".1"); err != nil {
		t.Fatal(err)
	}
	c := &collector{}
	restarted := New(path, dir, DefaultFilter(), c.sink)
	before, err := restarted.loadCheckpoint()
	if err != nil {
		t.Fatal("expected saved checkpoint")
	}
	if err := restarted.open(true); err == nil {
		t.Fatal("silently skipped a missing checkpointed file")
	}
	if after, err := restarted.loadCheckpoint(); err != nil || after != before || c.names() != "" {
		t.Fatal("checkpoint or receiver advanced across a rotation gap")
	}
}

func TestRejectedRecordIsIsolatedAndSkipped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, "")
	c := &collector{}
	tail := New(path, dir, DefaultFilter(), func(ctx context.Context, r []Record) error {
		for _, rec := range r {
			if rec.Event.Name == "poison" {
				return fmt.Errorf("%w: http 400", ErrRejected)
			}
		}
		return c.sink(ctx, r)
	})
	if err := tail.open(true); err != nil {
		t.Fatal(err)
	}
	defer func() { tail.file.Close() }()
	for _, name := range []string{"one", "two", "poison", "three", "four"} {
		appendLine(t, path, record(name))
	}
	if err := tail.drain(context.Background()); err != nil {
		t.Fatalf("a rejected record must not stall the stream: %v", err)
	}
	if c.names() != "one,two,three,four" || tail.Stats.Rejected.Load() != 1 {
		t.Fatalf("delivered %q, rejected %d", c.names(), tail.Stats.Rejected.Load())
	}
	if tail.acked.Offset != tail.read.Offset {
		t.Fatal("the checkpoint must move past a rejected record")
	}
}

func TestRecovery_FailedBatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, "")
	fail := true
	c := &collector{}
	tail := New(path, dir, DefaultFilter(), func(ctx context.Context, r []Record) error {
		if fail {
			return errors.New("kvisior down")
		}
		return c.sink(ctx, r)
	})
	if err := tail.open(true); err != nil {
		t.Fatal(err)
	}
	defer func() { tail.file.Close() }()
	for i := 0; i < 5; i++ {
		appendLine(t, path, record(fmt.Sprintf("r%d", i)))
	}
	if err := tail.drain(context.Background()); err == nil {
		t.Fatal("expected a delivery failure")
	}
	read := tail.Stats.Lines.Load()
	for i := 0; i < 3; i++ {
		if err := tail.drain(context.Background()); err == nil {
			t.Fatal("expected a delivery failure")
		}
	}
	if tail.Stats.Lines.Load() != read {
		t.Fatalf("retries re-read the file: %d lines, then %d", read, tail.Stats.Lines.Load())
	}
	if tail.acked.Offset != 0 {
		t.Fatal("the checkpoint moved before the batch was acknowledged")
	}
	fail = false
	appendLine(t, path, record("later"))
	if err := tail.drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.names() != "r0,r1,r2,r3,r4,later" {
		t.Fatalf("delivered %q", c.names())
	}
}

func TestRotationDoesNotCrossMissingNumberedBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, record("a"))
	tail := New(path, dir, DefaultFilter(), (&collector{}).sink)
	if err := tail.open(true); err != nil {
		t.Fatal(err)
	}
	defer tail.file.Close()
	if err := os.Rename(path, path+".2"); err != nil {
		t.Fatal(err)
	}
	appendLine(t, path, record("c"))
	before, _ := tail.loadCheckpoint()
	if err := tail.open(false); err == nil {
		t.Fatal("skipped missing audit.log.1")
	}
	if after, _ := tail.loadCheckpoint(); after != before {
		t.Fatal("overwrote the recoverable checkpoint")
	}
}

func TestOrderBackupsAcrossRotations(t *testing.T) {
	older := time.Unix(1, 0)
	newer := time.Unix(2, 0)
	for _, tt := range []struct {
		name  string
		files []logFile
		first string
	}{
		{"numbered", []logFile{{path: "audit.log.1", mtime: newer}, {path: "audit.log.2", mtime: older}}, "audit.log.2"},
		{"timestamped", []logFile{{path: "audit-2026-12-01T11-00-00.000.log", mtime: older}, {path: "audit-2026-12-01T10-00-00.000.log", mtime: newer}}, "audit-2026-12-01T10-00-00.000.log"},
		{"ambiguous", []logFile{{path: "audit.log.1", mtime: older}, {path: "audit.log.2", mtime: older}}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := orderBackups(tt.files, "audit.log")
			if tt.first == "" {
				if err == nil {
					t.Fatal("accepted ambiguous numbered rotation")
				}
			} else if err != nil || tt.files[0].path != tt.first {
				t.Fatalf("first = %s, error = %v", tt.files[0].path, err)
			}
		})
	}
}

func TestCopyTruncateRegrowsPastCursor(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%v", restart), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			appendLine(t, path, "")
			c := &collector{}
			tail := New(path, dir, DefaultFilter(), c.sink)
			if err := tail.open(true); err != nil {
				t.Fatal(err)
			}
			defer func() { tail.file.Close() }()
			appendLine(t, path, record("old"))
			if err := step(t, tail); err != nil {
				t.Fatal(err)
			}
			tail.saveCheckpoint(true)
			if err := os.WriteFile(path, []byte(record("new")+record("following")), 0600); err != nil {
				t.Fatal(err)
			}
			if restart {
				tail.file.Close()
				tail = New(path, dir, DefaultFilter(), c.sink)
				if err := tail.open(true); err != nil {
					t.Fatal(err)
				}
			}
			if err := step(t, tail); err != nil {
				t.Fatal(err)
			}
			if c.names() != "old,new,following" {
				t.Fatal(c.names())
			}
		})
	}
}

func TestSplitBatchKeepsOnlyUnfinishedSuffix(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%v", restart), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			appendLine(t, path, "")
			c := &collector{}
			sink := func(ctx context.Context, b []Record) error {
				if len(b) > 1 {
					return ErrRejected
				}
				if b[0].Event.Name == "later" {
					return context.DeadlineExceeded
				}
				return c.sink(ctx, b)
			}
			tail := New(path, dir, DefaultFilter(), sink)
			if err := tail.open(true); err != nil {
				t.Fatal(err)
			}
			defer func() { tail.file.Close() }()
			appendLine(t, path, record("accepted")+record("later"))
			if err := tail.drain(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected retry, got %v", err)
			}
			if c.names() != "accepted" || len(tail.pending) != 1 {
				t.Fatal("accepted prefix not acknowledged")
			}
			if restart {
				tail.file.Close()
				tail = New(path, dir, DefaultFilter(), c.sink)
				if err := tail.open(true); err != nil {
					t.Fatal(err)
				}
			} else {
				tail.sink = c.sink
			}
			if err := step(t, tail); err != nil {
				t.Fatal(err)
			}
			if c.names() != "accepted,later" {
				t.Fatal(c.names())
			}
		})
	}
}

func TestRotationDiscardsOnlySealedPartialTail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, "")
	c := &collector{}
	tail := New(path, dir, DefaultFilter(), c.sink)
	tail.PollInterval = time.Second
	if err := tail.open(true); err != nil {
		t.Fatal(err)
	}
	defer func() { tail.file.Close() }()
	appendLine(t, path, record("complete")+"partial")
	if err := step(t, tail); err != nil {
		t.Fatal(err)
	}
	if tail.Stats.Rejected.Load() != 0 {
		t.Fatal("live partial rejected")
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	appendLine(t, path, record("next"))
	appendLine(t, path+".tmp", record("unrelated"))
	if err := tail.open(false); err == nil {
		t.Fatal("advanced without stable backup observation")
	}
	tail.sealedSince = time.Now().Add(-2 * time.Second)
	if err := step(t, tail); err != nil {
		t.Fatal(err)
	}
	if c.names() != "complete,next" || tail.Stats.Rejected.Load() != 1 {
		t.Fatalf("events %s; rejected %d", c.names(), tail.Stats.Rejected.Load())
	}
	appendLine(t, path+".2.gz", "")
	files, err := tail.retained(0)
	if err != nil || len(files) != 2 {
		t.Fatalf("unexpected inventory: %v %v", files, err)
	}
}

func TestMeasureUsesTimestampRotationOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, "")
	tail := New(path, dir, DefaultFilter(), nil)
	if err := tail.open(true); err != nil {
		t.Fatal(err)
	}
	defer tail.file.Close()
	first := filepath.Join(dir, "audit-2026-12-01T10-00-00.000.log")
	second := filepath.Join(dir, "audit-2026-12-01T11-00-00.000.log")
	if err := os.Rename(path, first); err != nil {
		t.Fatal(err)
	}
	appendLine(t, second, "next")
	appendLine(t, path, "live")
	if err := os.Chtimes(second, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	tail.measure()
	s := tail.Status()
	if s.BacklogBytes != 8 || s.BacklogFiles != 2 || s.Headroom == nil || *s.Headroom != 1 {
		t.Fatalf("wrong backlog: %+v", s)
	}
}
