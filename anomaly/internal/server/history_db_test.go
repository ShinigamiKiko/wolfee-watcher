package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wolfee-watcher/anomaly-detector/internal/baseline"
	"github.com/wolfee-watcher/anomaly-detector/internal/broadcast"
)

func TestHistoryPagesAndSilentRevisions(t *testing.T) {
	dsn := os.Getenv("ANOMALY_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable migrated PostgreSQL")
	}
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, sql := range []string{
		`CREATE TEMP TABLE anomaly_events (LIKE public.anomaly_events INCLUDING ALL)`,
		`CREATE TEMP SEQUENCE temp_event_id OWNED BY anomaly_events.id`,
		`ALTER TABLE anomaly_events ALTER COLUMN id SET DEFAULT nextval('temp_event_id')`,
		`INSERT INTO anomaly_events(cluster_id,kind,data,ts) SELECT 'a','unexpected_listen','{}',now() FROM generate_series(1,501)`,
		`INSERT INTO anomaly_events(cluster_id,kind,data,ts) VALUES ('b','unexpected_listen','{}',now())`,
	} {
		if _, err = pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	var notices []string
	s := &Server{base: &baseline.Store{Cluster: "a"}, pool: pool, bcast: broadcast.NewWithPublisher(func(kind string, _ []byte) { notices = append(notices, kind) })}
	handler := s.Handler()
	read := func(path string) feedPage {
		r := httptest.NewRequest(http.MethodGet, "/api/anomalies"+path, nil).WithContext(ctx)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var page feedPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return page
	}
	initial := read("?latest=200")
	if initial.Revision != "501" || initial.LastID != "501" || initial.OldestID != "302" || !initial.HasOlder || initial.Count != 200 {
		t.Fatal("wrong latest page", initial.Revision, initial.LastID, initial.OldestID, initial.Count)
	}
	prev := read("?before=" + initial.OldestID)
	last := read("?before=" + prev.OldestID)
	if last.HasOlder || last.OldestID != "1" || last.LastID != "101" || last.Count != 101 || prev.Count != 200 {
		t.Fatal("incomplete page traversal")
	}
	if _, err = pool.Exec(ctx, `UPDATE anomaly_events SET data='{"occurrences":2}',revision=nextval('temp_event_id') WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	mutate := func(path string, id int) {
		r := httptest.NewRequest(http.MethodPost, "/api/anomalies/"+path+"?id="+strconv.Itoa(id), nil).WithContext(ctx)
		r.Header.Set("X-Acting-Role", "admin")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	mutate("silence", 1)
	mutate("silence", 4)
	delta := read("?afterRevision=" + initial.Revision + "&limit=2")
	if delta.Count != 1 || delta.LastID != "2" || !delta.HasMore || len(delta.SilencedIDs) != 1 || delta.SilencedIDs[0] != "1" {
		t.Fatal("revision feed", delta)
	}
	tail := read("?afterRevision=" + delta.Revision)
	if tail.HasMore || len(tail.SilencedIDs) != 1 || tail.SilencedIDs[0] != "4" {
		t.Fatal("revision tail", tail)
	}
	silent := read("/silent?limit=1")
	if silent.OldestID != "4" || !silent.HasOlder || read("/silent?before=4").OldestID != "1" {
		t.Fatal("silent page", silent)
	}
	mutate("unsilence", 1)
	restored := read("?afterRevision=" + tail.Revision)
	if restored.LastID != "1" || restored.Count != 1 || len(notices) != 3 || notices[0] != "anomaly_silenced" || notices[2] != "anomaly_event" {
		t.Fatal("restore", restored, notices)
	}
}
