package hub

import (
	"context"
	"errors"
	"os"
	"time"
	"fmt"
	"encoding/json"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"
	"testing"

	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func newTestHub() *Hub { return &Hub{} }

func TestEnvInt_DefaultOnMissing(t *testing.T) {
	if got := envInt("__MISSING_VAR_XYZ__", 42); got != 42 {
		t.Fatalf("envInt missing key = %d, want 42", got)
	}
}

// The caller provides a disposable database initialized by central-migrate.
func TestWindowHistoryReadsDatabaseAfterRestart(t *testing.T) {
	dsn := os.Getenv("DELIVERY_TEST_DSN")
	if dsn == "" { t.Skip("DELIVERY_TEST_DSN is not set") }
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil { t.Fatal(err) }
	defer pool.Close()
	name := fmt.Sprintf("history-%d", time.Now().UnixNano())
	for i:=0; i<3; i++ {
		data,_ := json.Marshal(map[string]any{"id":fmt.Sprint(i), "namespace":name, "pod":fmt.Sprintf("pod-%d",i%2), "ts":time.Now()})
		if _,err = pool.Exec(ctx, `INSERT INTO runtime_events(event_id,ts,data) VALUES($1,NOW(),$2)`,name+fmt.Sprint(i),data); err != nil { t.Fatal(err) }
	}
	h := &Hub{pool:pool}
	got,truncated,err:=h.GetWindowHistory(ctx,1,1,name,"pod-0","")
	if err != nil || len(got)!=1 || !truncated { t.Fatalf("filtered history len=%d truncated=%v err=%v",len(got),truncated,err) }
	var event map[string]any
	if err:=json.Unmarshal(got[0],&event); err!=nil || event["id"]!="2" { t.Fatalf("latest event %s, err %v",got[0],err) }
}

func TestEnvBool_DefaultOnMissing(t *testing.T) {
	if got := envBool("__MISSING_VAR_XYZ__", true); !got {
		t.Fatal("envBool missing key should return default true")
	}
}

func TestUnavailablePostgresKeepsReconnectingPool(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h := New(ctx, []string{"127.0.0.1:1"}, "delivery-startup-test", "postgres://test:test@127.0.0.1:1/test?sslmode=disable&connect_timeout=1")
	cancel()
	defer h.producer.Close()
	if h.sseConsumer != nil { t.Fatal("unneeded in-memory history consumer with PostgreSQL configured") }
	if h.Pool() == nil {
		t.Fatal("a database outage at startup must not permanently disable the reconnecting pool")
	}
	h.Pool().Close()
}

func TestPublishPreservesSeparateEventsAndPropagatesKafkaFailure(t *testing.T) {
	h := newTestHub()
	var count int
	h.produceRecords = func(context.Context, ...*kgo.Record) error { count++; return nil }
	e := &mapper.UIEvent{Pod: "pod-1", Syscall: "read"}
	if err := h.Publish(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if err := h.Publish(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if count != 2 || h.cntDedup.Load() != 0 || h.cntDropped.Load() != 0 {
		t.Fatal("source events were suppressed")
	}
	h.produceRecords = func(context.Context, ...*kgo.Record) error { return errors.New("broker unavailable") }
	if err := h.Publish(context.Background(), e); err == nil {
		t.Fatal("must return failed Kafka acknowledgement")
	}
}
