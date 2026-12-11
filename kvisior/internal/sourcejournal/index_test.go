package sourcejournal

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNumberedJournalPages(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	line := func(n int, ts time.Time) string {
		return fmt.Sprintf("{\"auditID\":\"%d\",\"stageTimestamp\":%q}\n", n, ts.Format(time.RFC3339Nano))
	}
	name := filepath.Join(dir, "audit.log")
	var cur strings.Builder
	for i := 200; i < 375; i++ {
		cur.WriteString(line(i, now))
	}
	cur.WriteString("malformed\n")
	if err := os.WriteFile(name, []byte(cur.String()), 0600); err != nil {
		t.Fatal(err)
	}
	older, err := os.Create(filepath.Join(dir, "audit.log.1.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(older)
	for i := 0; i < 200; i++ {
		ts := now.Add(-3 * 24 * time.Hour)
		if i < 70 {
			ts = now.Add(-10 * 24 * time.Hour)
		}
		fmt.Fprint(gz, line(i, ts))
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	older.Close()
	idx := pageIndex{dir: dir, node: "control"}
	s, err := idx.build(nil)
	if err != nil {
		t.Fatal(err)
	}
	idx.history = []*snapshot{s}
	idx.ready = time.Now()
	type response struct {
		Total    int
		Events   []event
		Snapshot string
		Skipped  int
	}
	request := func(period string, number, size int, id string) (response, int) {
		t.Helper()
		r := httptest.NewRequest("GET", fmt.Sprintf("/?range=%s&page=%d&size=%d&snapshot=%s", period, number, size, id), nil)
		w := httptest.NewRecorder()
		idx.numbered(w, r, period)
		var p response
		if w.Code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
				t.Fatal(err)
			}
		}
		return p, w.Code
	}
	for _, tc := range []struct {
		period string
		total  int
	}{{"24h", 175}, {"7d", 305}, {"all", 375}} {
		for _, size := range []int{50, 100, 150} {
			var got []string
			for page := 1; page <= (tc.total+size-1)/size; page++ {
				p, status := request(tc.period, page, size, s.id)
				if status != 200 || p.Total != tc.total || p.Skipped != 1 || p.Snapshot != s.id {
					t.Fatalf("page %s/%d status %d total %d", tc.period, page, status, p.Total)
				}
				if len(p.Events) != min(size, tc.total-len(got)) {
					t.Fatal("short intermediate page")
				}
				for _, e := range p.Events {
					got = append(got, e.ID)
				}
			}
			for i, id := range got {
				if id != fmt.Sprint(374-i) {
					t.Fatalf("missing or duplicate record: position %d: %s", i, id)
				}
			}
		}
	}
	if err := os.Rename(name, filepath.Join(dir, "audit-2026-01-03T00-00-00.000.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(line(375, now.Add(time.Second))), 0600); err != nil {
		t.Fatal(err)
	}
	p, status := request("all", 1, 100, s.id)
	if status != 200 || p.Events[0].ID != "374" {
		t.Fatal("unstable snapshot after rotation")
	}
	newer, err := idx.build(s)
	if err != nil || newer.windows["all"].count != 376 {
		t.Fatal("refresh missed new file", err)
	}
	if _, status := request("all", 5, 100, s.id); status != 400 {
		t.Fatal(status)
	}
	if _, status := request("all", 1, 50, "expired"); status != 409 {
		t.Fatal(status)
	}
}

func TestNavigateWhileCountingArchives(t *testing.T) {
	dir := t.TempDir()
	var lines strings.Builder
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	for i := 0; i < 125; i++ {
		fmt.Fprintf(&lines, "{\"auditID\":\"%d\",\"stageTimestamp\":%q}\n", i, ts)
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(lines.String()), 0600); err != nil {
		t.Fatal(err)
	}
	idx := pageIndex{dir: dir}
	snap, err := idx.build(nil)
	if err != nil {
		t.Fatal(err)
	}
	// The newest file is indexed. A second, older file is pending.
	idx.total = 2
	type result struct {
		Page               int
		Events, NextEvents []event
		Counting           bool
	}
	get := func(page int, options string, want int) result {
		t.Helper()
		r := httptest.NewRequest("GET", fmt.Sprintf("/?snapshot=%s&page=%d&size=50%s", snap.id, page, options), nil)
		w := httptest.NewRecorder()
		idx.numbered(w, r, "all")
		if w.Code != want {
			t.Fatalf("page %d: status %d, want %d", page, w.Code, want)
		}
		var body result
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	first := get(1, "&adjacent=1", 200)
	second := get(2, "&adjacent=1", 200)
	if !first.Counting || !second.Counting || len(first.NextEvents) != 50 || len(second.Events) != 50 || len(second.NextEvents) != 0 {
		t.Fatal("incorrect page boundaries during indexing")
	}
	for i, row := range second.Events {
		if row.ID != first.NextEvents[i].ID || row.ID != fmt.Sprint(74-i) {
			t.Fatalf("wrong page 2 row %d", i)
		}
	}
	get(3, "&adjacent=1", 202)
	get(1, "", 202)
	idx.done = idx.total
	second = get(2, "&adjacent=1", 200)
	third := get(3, "&adjacent=1", 200)
	if second.Counting || len(second.NextEvents) != 25 || len(third.Events) != 25 || third.Events[24].ID != "0" {
		t.Fatal("incomplete final page")
	}
}
