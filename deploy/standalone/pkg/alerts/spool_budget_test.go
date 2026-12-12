//go:build linux

package alerts

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestTraceeRollingWritersShareBudget(t *testing.T) {
	base := t.TempDir()
	t.Setenv("TRACEE_INGEST_SPOOL_MAX_BYTES", "8192")
	first, err := openSpool[[]int](base, "tracee-ingest")
	if err != nil {
		t.Fatal(err)
	}
	if err = first.push([]int{1}); err != nil {
		t.Fatal(err)
	}
	second, err := openSpool[[]int](base, "tracee-ingest")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var successes atomic.Int32
	for _, s := range []*diskSpool[[]int]{first, second} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.push([]int{2}) == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	st := first.stats()
	if successes.Load() != 1 || !st.Full || st.Records != 2 || st.UsedBytes != 8192 || st.Bytes != 6 {
		t.Fatalf("writes %d, stats %+v", successes.Load(), st)
	}
	files, err := first.files()
	if err != nil {
		t.Fatal(err)
	}
	if err = first.acknowledge(files[:1]); err != nil {
		t.Fatal(err)
	}
	if err = second.push([]int{3}); err != nil {
		t.Fatal(err)
	}
	if err = first.push([]int{4}); err == nil {
		t.Fatal("overwrote a queued record")
	}
}

func TestTraceeRestartAccountsForUnfinishedFiles(t *testing.T) {
	base := t.TempDir()
	t.Setenv("TRACEE_SOURCE_SPOOL_MAX_BYTES", "8192")
	dir := filepath.Join(base, "tracee-source")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for f, body := range map[string]string{".pending-complete": "[1]", ".pending-torn": "[2", "older.json": "[0]"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := openSpool[[]int](base, "tracee-source")
	if err != nil {
		t.Fatal(err)
	}
	stats := s.stats()
	if stats.Records != 2 || stats.Quarantined != 1 || !stats.Full || stats.UsedBytes != 12288 {
		t.Fatalf("restart stats %+v", stats)
	}
	if err = s.push([]int{3}); err == nil {
		t.Fatal("existing over-quota data was ignored")
	}
	files, err := s.files()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.acknowledge(files); err != nil {
		t.Fatal(err)
	}
	if err = s.push([]int{4}); err != nil {
		t.Fatal(err)
	}
}
