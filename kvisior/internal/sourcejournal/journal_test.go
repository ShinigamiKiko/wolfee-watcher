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

func TestPageAcrossRotationAndArchives(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	line := func(id string, ts time.Time) string {
		return fmt.Sprintf("{\"auditID\":%q,\"verb\":\"list\",\"stageTimestamp\":%q,\"requestObject\":{\"neverDisplay\":true}}\n", id, ts.Format(time.RFC3339Nano))
	}
	var b strings.Builder
	for i := 0; i < 103; i++ {
		b.WriteString(line(fmt.Sprint(i), now))
	}
	active := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(active, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(dir, "legacy-logrotate-test")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(legacy, "audit.log-20260102.gz")
	f, err := os.Create(backup)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	for i := 0; i < 105; i++ {
		fmt.Fprint(gz, line(fmt.Sprintf("older-%d", i), now.Add(-4*24*time.Hour)))
	}
	gz.Close()
	f.Close()
	old := now.Add(-4 * 24 * time.Hour)
	if err = os.Chtimes(backup, old, old); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(backup, filepath.Join(dir, "audit-2026-01-01T00-00-00.000.log")); err != nil {
		t.Fatal(err)
	}
	h := Handler(dir, "control")
	get := func(period, cursor string) (page, int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/?range="+period+"&cursor="+cursor, nil))
		var p page
		if w.Code == 200 {
			if err = json.Unmarshal(w.Body.Bytes(), &p); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(w.Body.String(), "neverDisplay") || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("unexpected response")
			}
		}
		return p, w.Code
	}
	p, code := get("24h", "")
	if code != 200 || len(p.Events) != 100 || p.Events[0].ID != "102" || p.Next == "" {
		t.Fatalf("first page %d %d", code, len(p.Events))
	}
	if err = os.Rename(active, filepath.Join(dir, "audit-2026-01-03T00-00-00.000.log")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(active, []byte(line("new", now)), 0600)
	p, code = get("24h", p.Next)
	if code != 200 || len(p.Events) != 3 || p.Events[0].ID != "2" {
		t.Fatalf("rotation %d %v", code, p.Events)
	}
	for _, period := range []string{"24h", "7d", "all"} {
		seen := map[string]bool{}
		next := ""
		for count := 0; count < 10; count++ {
			p, code = get(period, next)
			if code != 200 {
				t.Fatal(code)
			}
			for _, e := range p.Events {
				if seen[e.ID] {
					t.Fatalf("duplicate %s", e.ID)
				}
				seen[e.ID] = true
			}
			next = p.Next
			if next == "" {
				break
			}
		}
		want := 209
		if period == "24h" {
			want = 104
		}
		if len(seen) != want || next != "" {
			t.Fatalf("%s: got %d want %d", period, len(seen), want)
		}
	}
	if _, code := get("unbounded", ""); code != 400 {
		t.Fatal(code)
	}
	if _, code := get("all", "bogus"); code != 400 {
		t.Fatal(code)
	}
}
