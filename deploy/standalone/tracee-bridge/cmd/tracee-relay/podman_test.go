package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInventoryOnlyDropsConfirmedExternalIDs(t *testing.T) {
	id := strings.Repeat("a", 64)
	path := filepath.Join(t.TempDir(), "podman.ids")
	if err := os.WriteFile(path, []byte(id+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f := &podmanFilter{path: path}
	var lines []string
	for _, event := range []map[string]any{
		{"containerId": id},
		{"container": map[string]string{"id": id}},
		{"containerId": id[:12]},
		{"containerId": id, "podName": "api"},
		{"containerId": id, "kubernetes": map[string]string{"podUID": "k8s"}},
		{"containerId": id, "container": map[string]string{"id": "other"}},
		{"containerId": strings.Repeat("b", 64)},
		{"eventName": "execve"},
	} {
		raw, _ := json.Marshal(event)
		lines = append(lines, string(raw))
	}
	var got []string
	err := captureJournaled(context.Background(), strings.NewReader(strings.Join(lines, "\n")), func(batch []json.RawMessage) error {
		for _, raw := range batch {
			got = append(got, string(raw))
		}
		return nil
	}, nil, nil, f)
	if err != nil || strings.Join(got, "\n") != strings.Join(lines[2:], "\n") || f.skipped.Load() != 2 {
		t.Fatalf("events=%v skipped=%d err=%v", got, f.skipped.Load(), err)
	}
	stale := time.Now().Add(-3 * time.Minute)
	if err := os.Chtimes(path, stale, stale); err != nil {
		t.Fatal(err)
	}
	if (&podmanFilter{path: path}).exclude([]byte(lines[0])) {
		t.Fatal("stale inventory discarded event")
	}
	if err := os.WriteFile(path, []byte(id+"\ninvalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if (&podmanFilter{path: path}).exclude([]byte(lines[0])) {
		t.Fatal("partial inventory discarded event")
	}
}

func TestSplitRetryKeepsSuccessfulPrefix(t *testing.T) {
	var first int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rows []int
		if err := json.NewDecoder(r.Body).Decode(&rows); err != nil {
			t.Error(err)
			return
		}
		if len(rows) > 1 || rows[0] == 2 {
			w.WriteHeader(413)
			return
		}
		if rows[0] == 1 {
			first++
		}
	}))
	defer srv.Close()
	pending := []json.RawMessage{[]byte("1"), []byte("2"), []byte("3")}
	q := func([]byte, string) error { return errors.New("quarantine full") }
	if deliverPending(context.Background(), srv.Client(), srv.URL, &pending, q) || len(pending) != 2 {
		t.Fatal("invalid progress")
	}
	if !deliverPending(context.Background(), srv.Client(), srv.URL, &pending, func([]byte, string) error { return nil }) || first != 1 || len(pending) != 0 {
		t.Fatalf("first=%d remaining=%d", first, len(pending))
	}
}
