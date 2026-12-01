package logcollect

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wolfee-watcher/forensic-watcher/internal/fswatch"
)

func TestLargeRecordFragmentsSurviveRetryAndPreserveBytes(t *testing.T) {
	var got []fswatch.LogEntry
	fail := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Entries []fswatch.LogEntry `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if fail {
			fail = false
			http.Error(w, "temporary", 503)
			return
		}
		got = append(got, body.Entries...)
		w.Header().Set("X-Log-Delivery-Protocol", "2")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	t.Setenv("KVISIOR_URL", srv.URL)
	dir, stateDir := t.TempDir(), t.TempDir()
	raw := "2026-06-10T12:00:01Z stdout F " + strings.Repeat("x", 5<<20) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "0.log"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	c := New(dir, "node-test", fswatch.NewCentralClient(), nil)
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	d := &durableCollector{collector: c, dir: stateDir, files: map[string]durableFile{}}
	if err := d.collect(context.Background(), ct); err == nil {
		t.Fatal("expected failure")
	}
	d = &durableCollector{collector: c, dir: stateDir, files: map[string]durableFile{}}
	if err := d.load(); err != nil {
		t.Fatal(err)
	}
	if err := d.collect(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].FragmentID == "" || got[0].FragmentID != got[1].FragmentID || !got[1].FragmentFinal {
		t.Fatalf("invalid fragment sequence: %d", len(got))
	}
	a, err := base64.StdEncoding.DecodeString(got[0].RawBase64)
	if err != nil {
		t.Fatal(err)
	}
	b, err := base64.StdEncoding.DecodeString(got[1].RawBase64)
	if err != nil {
		t.Fatal(err)
	}
	if string(a)+string(b) != raw || got[1].FragmentOffset != int64(len(a)) {
		t.Fatal("fragments did not preserve bytes and offsets")
	}
}

func TestCompressedFileShorterThanCursorIsReplayed(t *testing.T) {
	var got []fswatch.LogEntry
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Entries []fswatch.LogEntry `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		got = append(got, body.Entries...)
		w.Header().Set("X-Log-Delivery-Protocol", "2")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	t.Setenv("KVISIOR_URL", srv.URL)
	dir, stateDir := t.TempDir(), t.TempDir()
	path := filepath.Join(dir, "0.log.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	_, _ = z.Write([]byte("2026-06-10T12:00:01Z stdout F line\n"))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	id, err := fileIdentity(info)
	if err != nil {
		t.Fatal(err)
	}
	d := &durableCollector{collector: New(dir, "node-test", fswatch.NewCentralClient(), nil), dir: stateDir, files: map[string]durableFile{dir + "/" + id: {Generation: "old", Offset: 10000}}}
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	if err := d.collect(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Log != "line" {
		t.Fatalf("expected replayed line, got %+v", got)
	}
	if d.files[dir+"/"+id].Generation == "old" {
		t.Fatal("generation was not replaced")
	}
}

func TestLargeRecordRestartAfterFirstFragment(t *testing.T) {
	var got []fswatch.LogEntry
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Entries []fswatch.LogEntry `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		requests++
		if requests == 2 {
			http.Error(w, "temporary", 503)
			return
		}
		got = append(got, body.Entries...)
		w.Header().Set("X-Log-Delivery-Protocol", "2")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	t.Setenv("KVISIOR_URL", srv.URL)
	dir, stateDir := t.TempDir(), t.TempDir()
	raw := "2026-06-10T12:00:01Z stdout F " + strings.Repeat("z", 5<<20) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "0.log"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	c := New(dir, "node-test", fswatch.NewCentralClient(), nil)
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	d := &durableCollector{collector: c, dir: stateDir, files: map[string]durableFile{}}
	if err := d.collect(context.Background(), ct); err == nil {
		t.Fatal("expected second fragment failure")
	}
	d = &durableCollector{collector: c, dir: stateDir, files: map[string]durableFile{}}
	if err := d.load(); err != nil {
		t.Fatal(err)
	}
	if err := d.collect(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].FragmentID != got[1].FragmentID || !got[1].FragmentFinal {
		t.Fatalf("invalid fragment delivery: %d", len(got))
	}
	a, _ := base64.StdEncoding.DecodeString(got[0].RawBase64)
	b, _ := base64.StdEncoding.DecodeString(got[1].RawBase64)
	if string(a)+string(b) != raw {
		t.Fatal("restart lost bytes")
	}
}

func TestDurableLogsRetryAndSameTimestamp(t *testing.T) {
	var attempts [][]fswatch.LogEntry
	fail := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Entries []fswatch.LogEntry `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		attempts = append(attempts, body.Entries)
		if fail {
			http.Error(w, "unavailable", 503)
			return
		}
		w.Header().Set("X-Log-Delivery-Protocol", "2")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	t.Setenv("KVISIOR_URL", srv.URL)
	dir, stateDir := t.TempDir(), t.TempDir()
	path := filepath.Join(dir, "0.log")
	line := "2026-06-10T12:00:01Z stdout F same timestamp\n"
	if err := os.WriteFile(path, []byte(line+line), 0600); err != nil {
		t.Fatal(err)
	}
	c := New(dir, "node-test", fswatch.NewCentralClient(), nil)
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	d := &durableCollector{collector: c, dir: stateDir, files: map[string]durableFile{}}
	if err := d.load(); err != nil {
		t.Fatal(err)
	}
	if err := d.collect(context.Background(), ct); err == nil {
		t.Fatal("expected a failed push")
	}
	d = &durableCollector{collector: c, dir: stateDir, files: map[string]durableFile{}}
	if err := d.load(); err != nil {
		t.Fatal(err)
	}
	fail = false
	if err := d.collect(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 2 || len(attempts[0]) != 2 || len(attempts[1]) != 2 {
		t.Fatalf("attempts: %+v", attempts)
	}
	if attempts[0][0].DeliveryID == attempts[0][1].DeliveryID {
		t.Fatal("same timestamp entries must have distinct IDs")
	}
	for i := range attempts[0] {
		if attempts[0][i].DeliveryID != attempts[1][i].DeliveryID {
			t.Fatal("retry changed ID")
		}
	}
	if err := d.collect(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 2 {
		t.Fatal("acknowledged records were sent again")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(line); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.collect(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 3 || len(attempts[2]) != 1 || attempts[2][0].DeliveryID == attempts[1][1].DeliveryID {
		t.Fatalf("late same-timestamp entry not delivered independently: %+v", attempts)
	}
}

func TestMalformedCRIRecordPreservesOriginal(t *testing.T) {
	var got []fswatch.LogEntry
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Entries []fswatch.LogEntry `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		got = append(got, body.Entries...)
		w.Header().Set("X-Log-Delivery-Protocol", "2")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	t.Setenv("KVISIOR_URL", srv.URL)
	dir, stateDir := t.TempDir(), t.TempDir()
	raw := "broken record\n2026-06-10T12:00:01Z stdout F next\n"
	if err := os.WriteFile(filepath.Join(dir, "0.log"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	d := &durableCollector{collector: New(dir, "node-test", fswatch.NewCentralClient(), nil), dir: stateDir, files: map[string]durableFile{}}
	if err := d.collect(context.Background(), container{ns: "ns", pod: "pod", name: "app", dir: dir}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ParseError == "" || got[1].Log != "next" {
		t.Fatalf("unexpected records: %+v", got)
	}
	original, err := base64.StdEncoding.DecodeString(got[0].RawBase64)
	if err != nil || string(original) != "broken record\n" {
		t.Fatalf("raw record lost: %q %v", original, err)
	}
}

func TestDurableLogsRequireProtocolAcknowledgement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	t.Setenv("KVISIOR_URL", srv.URL)
	dir, stateDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "0.log"), []byte("2026-06-10T12:00:01Z stdout F data\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := New(dir, "node-test", fswatch.NewCentralClient(), nil)
	d := &durableCollector{collector: c, dir: stateDir, files: map[string]durableFile{}}
	if err := d.collect(context.Background(), container{ns: "ns", pod: "pod", name: "app", dir: dir}); err == nil {
		t.Fatal("legacy receiver must not acknowledge the durable protocol")
	}
	for _, file := range d.files {
		if file.Offset != 0 {
			t.Fatal("offset advanced despite missing protocol acknowledgement")
		}
	}
}

func TestDurableCompressedLog(t *testing.T) {
	var delivered []fswatch.LogEntry
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Entries []fswatch.LogEntry `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		delivered = append(delivered, body.Entries...)
		w.Header().Set("X-Log-Delivery-Protocol", "2")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	t.Setenv("KVISIOR_URL", srv.URL)
	dir, stateDir := t.TempDir(), t.TempDir()
	f, err := os.Create(filepath.Join(dir, "0.log.20260610.gz"))
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	if _, err := z.Write([]byte("2026-06-10T12:00:01Z stdout F compressed\n")); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	c := New(dir, "node-test", fswatch.NewCentralClient(), nil)
	d := &durableCollector{collector: c, dir: stateDir, files: map[string]durableFile{}}
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	if err := d.collect(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	if err := d.collect(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	if len(delivered) != 1 || delivered[0].Log != "compressed" {
		t.Fatalf("unexpected entries: %+v", delivered)
	}
}
