package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestAnomalyHistoryReadableByUIRole(t *testing.T) {
	s, _ := forensicIndexTestStore(t)
	ctx := context.Background()
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET ROLE ww_ui`); err != nil {
		t.Fatal(err)
	}
	defer conn.Exec(ctx, `RESET ROLE`)
	if _, err := conn.Exec(ctx, `SELECT src_namespace,src_pod FROM anomaly_events WHERE silenced_at IS NULL LIMIT 1`); err != nil {
		t.Fatalf("UI role cannot read anomaly history: %v", err)
	}
}

func TestAnomalyHistoryFiltersPodBeforePagination(t *testing.T) {
	s, ns := forensicIndexTestStore(t)
	ctx := context.Background()
	defer s.pool.Exec(ctx, `DELETE FROM anomaly_events WHERE src_namespace=$1`, ns)
	for _, tc := range []struct {
		pod   string
		count int
	}{{"api", 4}, {"other", 2}} {
		for i := 0; i < tc.count; i++ {
			id := fmt.Sprintf("%s-%s-%d", ns, tc.pod, i)
			data, _ := json.Marshal(map[string]any{
				"id": id, "ts": time.Now(), "src_namespace": ns, "src_pod": tc.pod,
				"src_node": "node-a", "kind": "unexpected_binary", "detail": id,
			})
			if _, err := s.pool.Exec(ctx, `INSERT INTO anomaly_events(ts,kind,data,ext_id) VALUES($1,'unexpected_binary',$2,$3)`, time.Now(), data, id); err != nil {
				t.Fatal(err)
			}
		}
	}

	summaries, err := s.AnomalySummaries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int64{}
	for _, item := range summaries {
		if item.Namespace == ns {
			counts[item.Pod] = item.Count
		}
	}
	if counts["api"] != 4 || counts["other"] != 2 {
		t.Fatalf("unexpected anomaly counters: %+v", counts)
	}

	seen := map[string]bool{}
	from := time.Now().Add(-time.Hour)
	var before int64
	for {
		page, next, err := s.AnomalyHistory(ctx, ns, "api", from, before, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range page {
			var event struct {
				ID  string `json:"id"`
				Pod string `json:"src_pod"`
			}
			if err := json.Unmarshal(raw, &event); err != nil {
				t.Fatal(err)
			}
			if event.Pod != "api" || seen[event.ID] {
				t.Fatalf("wrong or duplicate event in anomaly page: %+v", event)
			}
			seen[event.ID] = true
		}
		if next == 0 {
			break
		}
		before = next
	}
	if len(seen) != 4 {
		t.Fatalf("got %d selected-pod events, want 4", len(seen))
	}
}
