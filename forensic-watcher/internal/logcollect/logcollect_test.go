package logcollect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wolfee-watcher/forensic-watcher/internal/fswatch"
)

func startCentral(t *testing.T, fail func(req int) bool) (*[][]fswatch.LogEntry, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	batches := &[][]fswatch.LogEntry{}
	offsets := map[string]int64{}
	req := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]int64{"offset": offsets[r.URL.Query().Get("source")]})
			return
		}
		var body fswatch.LogFileBatch
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode push body: %v", err)
		}
		if body.Node != "node-test" {
			t.Errorf("push body node = %q, want %q", body.Node, "node-test")
		}
		req++
		if fail != nil && fail(req) {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		if offsets[body.Source] == body.Start || (body.ResetFrom != nil && *body.ResetFrom == offsets[body.Source]) {
			*batches = append(*batches, body.Entries)
			offsets[body.Source] = body.End
		}
		_ = json.NewEncoder(w).Encode(map[string]int64{"offset": offsets[body.Source]})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("KVISIOR_URL", srv.URL)
	return batches, &mu
}

func writeBurst(t *testing.T, dir string, base time.Time, total int) (string, int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for i := 0; i < total; i++ {
		fmt.Fprintf(&sb, "%s stdout F line-%d\n",
			base.Add(time.Duration(i)*time.Millisecond).Format(time.RFC3339Nano), i)
	}
	logPath := filepath.Join(dir, "0.log")
	if err := os.WriteFile(logPath, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return logPath, sb.Len()
}

func flatten(batches [][]fswatch.LogEntry) []string {
	var out []string
	for _, b := range batches {
		for _, e := range b {
			out = append(out, e.Log)
		}
	}
	return out
}

func TestCollectContainer_AllLinesBeforeCursor(t *testing.T) {
	batches, mu := startCentral(t, nil)

	root := t.TempDir()
	dir := filepath.Join(root, "ns_pod_uid", "app")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "0.log")
	old := "2026-06-10T11:59:00.000000000Z stdout F already stored\n" +
		"2026-06-10T12:00:00.000000000Z stdout F cursor line\n"
	if err := os.WriteFile(logPath, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}

	c := New(root, "node-test", fswatch.NewCentralClient(), nil)
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	if err := c.collectContainer(context.Background(), ct); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	*batches = nil
	mu.Unlock()
	c = New(root, "node-test", fswatch.NewCentralClient(), nil)

	if err := c.collectContainer(context.Background(), ct); err != nil {
		t.Fatalf("collectContainer: %v", err)
	}
	mu.Lock()
	got := len(*batches)
	mu.Unlock()
	if got != 0 {
		t.Fatalf("pushed %d batch(es), want 0: every line is at or before the cursor", got)
	}
	st := c.files[logPath]
	if st == nil || st.offset != int64(len(old)) {
		t.Fatalf("offset not committed after empty batch: got %+v, want offset=%d", st, len(old))
	}

	fresh := "2026-06-10T12:01:00.000000000Z stdout F fresh line\n"
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(fresh); err != nil {
		t.Fatal(err)
	}
	f.Close()

	if err := c.collectContainer(context.Background(), ct); err != nil {
		t.Fatalf("collectContainer: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if lines := flatten(*batches); len(lines) != 1 || lines[0] != "fresh line" {
		t.Fatalf("delivered = %v, want exactly the fresh line", lines)
	}
	if want := int64(len(old) + len(fresh)); st.offset != want {
		t.Fatalf("offset = %d after push, want %d", st.offset, want)
	}
}

func TestCollectContainer_Burst(t *testing.T) {
	batches, mu := startCentral(t, nil)

	root := t.TempDir()
	dir := filepath.Join(root, "ns_pod_uid", "app")
	total := maxLinesPerBatch + 3
	base := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	logPath, size := writeBurst(t, dir, base, total)

	c := New(root, "node-test", fswatch.NewCentralClient(), nil)
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	if err := c.collectContainer(context.Background(), ct); err != nil {
		t.Fatalf("collectContainer: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*batches) != 2 || len((*batches)[0]) != maxLinesPerBatch || len((*batches)[1]) != total-maxLinesPerBatch {
		sizes := make([]int, 0, len(*batches))
		for _, b := range *batches {
			sizes = append(sizes, len(b))
		}
		t.Fatalf("batch sizes = %v, want [%d %d]", sizes, maxLinesPerBatch, total-maxLinesPerBatch)
	}
	for i, line := range flatten(*batches) {
		if want := fmt.Sprintf("line-%d", i); line != want {
			t.Fatalf("delivered[%d] = %q, want %q (a line was dropped or reordered)", i, line, want)
		}
	}
	if st := c.files[logPath]; st == nil || st.offset != int64(size) {
		t.Fatalf("offset = %+v after full drain, want %d", st, size)
	}

}

func TestCollectContainerSplitsChunksByBytes(t *testing.T) {
	batches, mu := startCentral(t, nil)

	root := t.TempDir()
	dir := filepath.Join(root, "ns_pod_uid", "app")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	big := strings.Repeat("x", maxLineBytes)
	total := maxChunkBytes/maxLineBytes + 40
	var sb strings.Builder
	for i := 0; i < total; i++ {
		fmt.Fprintf(&sb, "%s stdout F %s\n",
			base.Add(time.Duration(i)*time.Millisecond).Format(time.RFC3339Nano), big)
	}
	if err := os.WriteFile(filepath.Join(dir, "0.log"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	c := New(root, "node-test", fswatch.NewCentralClient(), nil)
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	if err := c.collectContainer(context.Background(), ct); err != nil {
		t.Fatalf("collectContainer: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*batches) < 2 {
		t.Fatalf("got %d batch(es), want the poll split into byte-bounded chunks", len(*batches))
	}
	delivered := 0
	for i, b := range *batches {
		raw := 0
		for _, e := range b {
			rawEntry, _ := json.Marshal(e)
			raw += len(rawEntry) + 1
		}

		if raw > maxChunkBytes {
			t.Fatalf("chunk %d carries %d raw bytes, over the byte budget", i, raw)
		}
		delivered += len(b)
	}
	if delivered != total {
		t.Fatalf("delivered %d line(s), want %d", delivered, total)
	}
}

func TestCollectContainer_ResumeAfterFailure(t *testing.T) {
	batches, mu := startCentral(t, func(req int) bool { return req == 2 })

	root := t.TempDir()
	dir := filepath.Join(root, "ns_pod_uid", "app")
	total := maxLinesPerBatch + 3
	base := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	logPath, _ := writeBurst(t, dir, base, total)

	c := New(root, "node-test", fswatch.NewCentralClient(), nil)
	ct := container{ns: "ns", pod: "pod", name: "app", dir: dir}
	if err := c.collectContainer(context.Background(), ct); err == nil {
		t.Fatal("collectContainer must report the failed chunk")
	}
	if st := c.files[logPath]; st == nil || st.offset <= 0 {
		t.Fatalf("offset = %+v after failed drain, want first acknowledged chunk", st)
	}

	if err := c.collectContainer(context.Background(), ct); err != nil {
		t.Fatalf("retry poll: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	lines := flatten(*batches)
	if len(lines) != total {
		t.Fatalf("delivered %d line(s) across the retry, want %d (loss or duplication)", len(lines), total)
	}
	for i, line := range lines {
		if want := fmt.Sprintf("line-%d", i); line != want {
			t.Fatalf("delivered[%d] = %q, want %q", i, line, want)
		}
	}
}
