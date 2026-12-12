package auditlog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeForwarder struct {
	events []json.RawMessage
	fail   bool
}

func (f *fakeForwarder) Forward(events []json.RawMessage) error {
	if f.fail {
		return errors.New("unavailable")
	}
	f.events = append(f.events, events...)
	return nil
}
func sample(id, verb string) string {
	return `{"auditID":"` + id + `","stage":"ResponseComplete","verb":"` + verb + `","stageTimestamp":"2026-11-30T00:00:00Z","user":{"username":"alice"},"sourceIPs":["192.0.2.1"],"userAgent":"kubectl","objectRef":{"resource":"pods","namespace":"test","name":"p"},"responseStatus":{"code":200}}` + "\n"
}

func TestAuditReaderRetriesAndResumesAcrossRotation(t *testing.T) {
	dir := t.TempDir()
	state := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, []byte(sample("a", "get")), 0600); err != nil {
		t.Fatal(err)
	}
	f := &fakeForwarder{fail: true}
	r := &Reader{Path: path, StateDir: state, Forwarder: f}
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err == nil {
		t.Fatal("expected durable delivery failure")
	}
	if r.state.Offset != 0 {
		t.Fatal("advanced cursor after delivery failure")
	}
	f.fail = false
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	if len(f.events) != 1 {
		t.Fatalf("got %d events", len(f.events))
	}
	if err := os.Rename(path, filepath.Join(dir, "audit-rotated.log")); err != nil {
		t.Fatal(err)
	}
	old, err := os.OpenFile(filepath.Join(dir, "audit-rotated.log"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = old.WriteString(sample("b", "list"))
	old.Close()
	if err := os.WriteFile(path, []byte(sample("c", "get")), 0600); err != nil {
		t.Fatal(err)
	}
	r = &Reader{Path: path, StateDir: state, Forwarder: f}
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	if len(f.events) != 3 {
		t.Fatalf("got %d events, want 3", len(f.events))
	}
	var e struct {
		ID        string   `json:"id"`
		Kind      string   `json:"kind"`
		SourceIPs []string `json:"sourceIPs"`
		UserAgent string   `json:"userAgent"`
	}
	if err := json.Unmarshal(f.events[1], &e); err != nil {
		t.Fatal(err)
	}
	if e.ID != "auditlog:b" || e.Kind != "list" || len(e.SourceIPs) != 1 || e.UserAgent != "kubectl" {
		t.Fatalf("unexpected audit event %+v", e)
	}
}

func TestPartialLineWaitsAndMissingRotationIsReported(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	data := sample("x", "get")
	if err := os.WriteFile(path, []byte(data[:len(data)-1]), 0600); err != nil {
		t.Fatal(err)
	}
	f := &fakeForwarder{}
	r := &Reader{Path: path, StateDir: t.TempDir(), Forwarder: f}
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	if r.state.Offset != 0 || len(f.events) != 0 {
		t.Fatal("partial record was acknowledged")
	}
	if err := os.Rename(path, filepath.Join(t.TempDir(), "missing.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(sample("new", "get")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err != nil || len(f.events) != 1 || r.state.LastIssue == nil || r.state.LastIssue.Reason != "saved generation missing" {
		t.Fatalf("expected gap report and resumption: %+v %v", r.state, err)
	}
}

func TestStartAtEndKeepsPartialRecordForLater(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	line := sample("new", "list")
	partial := line[:len(line)-3]
	if err := os.WriteFile(path, []byte(sample("old", "get")+partial), 0600); err != nil {
		t.Fatal(err)
	}
	f := &fakeForwarder{}
	r := &Reader{Path: path, StateDir: t.TempDir(), Forwarder: f, StartAtEnd: true}
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	if len(f.events) != 0 {
		t.Fatal("historic event replayed")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.WriteString(line[len(partial):])
	file.Close()
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	if len(f.events) != 1 {
		t.Fatalf("got %d records; wanted completed partial record", len(f.events))
	}
}

func TestReaderResumesThroughTwoRotations(t *testing.T) {
	for _, names := range [][]string{
		{"audit.log.2", "audit.log.1"},
		{"audit-2026-12-01T10-00-00.000.log", "audit-2026-12-01T11-00-00.000.log"},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		f := &fakeForwarder{}
		r := &Reader{Path: path, StateDir: t.TempDir(), Forwarder: f}
		if err := r.load(); err != nil {
			t.Fatal(err)
		}
		for i, id := range []string{"a", "b", "c"} {
			if err := os.WriteFile(path, []byte(sample(id, "get")), 0600); err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				if err := r.poll(); err != nil {
					t.Fatal(err)
				}
			}
			if i < len(names) {
				if err := os.Rename(path, filepath.Join(dir, names[i])); err != nil {
					t.Fatal(err)
				}
			}
		}
		for i := 0; i < 3; i++ {
			if err := r.load(); err != nil {
				t.Fatal(err)
			}
			if err := r.poll(); err != nil {
				t.Fatal(err)
			}
		}
		if len(f.events) != 3 {
			t.Fatalf("%v: delivered %d events", names, len(f.events))
		}
		for i, want := range []string{"a", "b", "c"} {
			var ev struct{ ID string }
			if err := json.Unmarshal(f.events[i], &ev); err != nil || ev.ID != "auditlog:"+want {
				t.Fatalf("%v: unexpected event %d: %s", names, i, f.events[i])
			}
		}
	}
}

func TestRotationGapReportsMissingGeneration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	f := &fakeForwarder{}
	r := &Reader{Path: path, StateDir: t.TempDir(), Forwarder: f}
	if err := os.WriteFile(path, []byte(sample("a", "get")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	saved := r.state
	if err := os.Rename(path, path+".2"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(sample("c", "get")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err != nil || r.state.LastIssue == nil || r.state.LastIssue.Inode != saved.Inode || r.state.LastIssue.Reason != "missing numbered audit backup" {
		t.Fatalf("missing .1 backup not reported: cursor %+v, error %v", r.state, err)
	}
	if err := r.poll(); err != nil || len(f.events) != 2 {
		t.Fatalf("did not resume current log: %d %v", len(f.events), err)
	}
}

func TestRewrittenAuditAndLargeRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	f := &fakeForwarder{}
	r := &Reader{Path: path, StateDir: t.TempDir(), Forwarder: f}
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	poll := func() {
		t.Helper()
		if err := r.poll(); err != nil {
			t.Fatal(err)
		}
	}
	write(sample("before", "get"))
	poll()
	large := strings.Replace(sample("after", "list"), "{", "{\"requestObject\":{\"body\":\""+strings.Repeat("x", 9<<20)+"\"},", 1)
	write(large)
	poll()
	poll()
	if len(f.events) != 2 || !strings.Contains(string(f.events[1]), "auditlog:after") || r.state.Offset != int64(len(large)) {
		t.Fatalf("events=%d offset=%d", len(f.events), r.state.Offset)
	}
}
func TestSealedUnterminatedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	f := &fakeForwarder{}
	r := &Reader{Path: path, StateDir: t.TempDir(), Forwarder: f}
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.TrimSuffix(sample("old", "get"), "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(sample("new", "list")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	r.sealedSince = time.Now().Add(-time.Minute)
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
	if len(f.events) != 2 {
		t.Fatalf("got %d", len(f.events))
	}
}
