package auditlog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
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
	if e.ID != "auditlog:b:ResponseComplete" || e.Kind != "list" || len(e.SourceIPs) != 1 || e.UserAgent != "kubectl" {
		t.Fatalf("unexpected audit event %+v", e)
	}
}

func TestPartialLineAndMissingRotationAreNotAcknowledged(t *testing.T) {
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
	if err := r.poll(); err == nil {
		t.Fatal("missing rotated file was silently skipped")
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
			if err := json.Unmarshal(f.events[i], &ev); err != nil || ev.ID != "auditlog:"+want+":ResponseComplete" {
				t.Fatalf("%v: unexpected event %d: %s", names, i, f.events[i])
			}
		}
	}
}

func TestRotationGapKeepsSavedInode(t *testing.T) {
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
	if err := r.poll(); err == nil || r.state != saved {
		t.Fatalf("advanced across missing .1 backup: cursor %+v, error %v", r.state, err)
	}
}
