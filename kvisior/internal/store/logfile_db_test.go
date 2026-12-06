package store

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestLogFileCheckpointRoundTrip(t *testing.T) {
	dsn := os.Getenv("AUDIT_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable database migrated with central-migrate")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := (&Store{pool: pool}).Cluster(fmt.Sprintf("log-file-%d", time.Now().UnixNano()))
	defer func() {
		for _, table := range []string{"container_logs", "log_cursors"} {
			if _, err := pool.Exec(ctx, "DELETE FROM "+table+" WHERE cluster_id=$1", s.id); err != nil {
				t.Error(err)
			}
		}
	}()
	now := time.Now().UTC().Truncate(time.Microsecond)
	b := LogFileBatch{Node: "test-node", NS: "test", Pod: "pod", Container: "app", Source: strings.Repeat("a", 64), End: 100, Entries: []ContainerLogEntry{{now, "same"}}}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func(batch LogFileBatch) {
			defer wg.Done()
			if offset, err := s.InsertLogFileBatch(ctx, batch); err != nil || offset != 100 {
				t.Errorf("first delivery: %d %v", offset, err)
			}
		}(b)
	}
	wg.Wait()
	b.Start, b.End = 100, 200
	if offset, err := s.InsertLogFileBatch(ctx, b); err != nil || offset != 200 {
		t.Fatal(offset, err)
	}
	b.Start, b.End = 0, 300
	if offset, err := s.InsertLogFileBatch(ctx, b); err != nil || offset != 200 {
		t.Fatalf("overlapping retry: %d %v", offset, err)
	}
	b.Source = strings.Repeat("b", 64)
	b.Entries = []ContainerLogEntry{{now.Add(-time.Hour), "older"}}
	if offset, err := s.InsertLogFileBatch(ctx, b); err != nil || offset != 300 {
		t.Fatal(offset, err)
	}
	if offset, err := s.LogFileOffset(ctx, b.Node, b.Source); err != nil || offset != 300 {
		t.Fatal(offset, err)
	}
	lines, _, err := s.QueryContainerLogs(ctx, "test", "pod", "app", 7200)
	if err != nil || len(lines) != 3 {
		t.Fatalf("stored records: %v %v", lines, err)
	}
	legacy, err := s.LoadLogCursors(ctx, b.Node)
	if err != nil || len(legacy) != 0 {
		t.Fatalf("legacy cursors: %v %v", legacy, err)
	}
}
