package store

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestPodActivityAndDiffPages(t *testing.T) {
	dsn := os.Getenv("DELIVERY_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable migrated PostgreSQL")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	st := &Store{pool: pool}
	ns := fmt.Sprintf("perf-test-%d", time.Now().UnixNano())
	db := st
	at := time.Now().UTC().Add(-time.Minute)
	uid := "uid"
	for i := 0; i < 5; i++ {
		_, err = pool.Exec(ctx, `INSERT INTO runtime_events(event_id,ts,data) VALUES($1,$2,jsonb_build_object('namespace',$3::text,'pod','pod','syscall','execve','podUID','uid'))`, ns+fmt.Sprint(i), at, ns)
		if err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.PodStats(ctx, ns, "pod", at.Add(-time.Hour), &uid)
	if err != nil || len(rows) != 1 || rows[0].Count != 5 {
		t.Fatalf("stats %+v, %v", rows, err)
	}
	for i := 0; i < 3; i++ {
		err = db.InsertForensicEvents(ctx, ns, "pod", []ForensicEntry{{Path: fmt.Sprint(i), Op: "modified", Mtime: at.Format(time.RFC3339Nano), SnappedAt: at.Format(time.RFC3339Nano)}})
		if err != nil {
			t.Fatal(err)
		}
	}
	page, next, err := db.ForensicPage(ctx, ns, "pod", 0, 2)
	if err != nil || len(page) != 2 || next == "" {
		t.Fatalf("first page %+v, cursor %q, err %v", page, next, err)
	}
	cursor, err := strconv.ParseInt(next, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	page, next, err = db.ForensicPage(ctx, ns, "pod", cursor, 2)
	if err != nil || len(page) != 1 || page[0].Path != "0" || next != "" {
		t.Fatalf("last page %+v, cursor %q err %v", page, next, err)
	}
}
