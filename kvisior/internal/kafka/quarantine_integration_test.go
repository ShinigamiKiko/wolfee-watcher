package kafka

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

type discardPublisher struct{}

func (discardPublisher) Publish(hub.Event) error { return nil }

func TestQuarantineAndDeliveryIntegration(t *testing.T) {
	dsn, broker := os.Getenv("RESILIENCE_TEST_DSN"), os.Getenv("RESILIENCE_TEST_BROKER")
	if dsn == "" || broker == "" {
		t.Skip("requires isolated Kafka and PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := store.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	topic := fmt.Sprintf("resilience-test-%d", time.Now().UnixNano())
	adminClient, err := kgo.NewClient(kgo.SeedBrokers(broker))
	if err != nil {
		t.Fatal(err)
	}
	defer adminClient.Close()
	if _, err := kadm.NewClient(adminClient).CreateTopics(ctx, 1, 1, nil, topic, topic+"-quarantine"); err != nil {
		t.Fatal(err)
	}
	consumer, err := New([]string{broker}, topic, discardPublisher{}, rules.New(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); consumer.Run(ctx) }()
	defer func() { cancel(); <-done }()
	producer, err := kgo.NewClient(kgo.SeedBrokers(broker))
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	valid := []byte(`{"id":"resilience-valid","syscall":"execve","ts":"2026-11-29T00:00:00Z"}`)
	if err := producer.ProduceSync(ctx, &kgo.Record{Topic: topic, Value: []byte(`{broken`)}, &kgo.Record{Topic: topic, Value: valid}).FirstErr(); err != nil {
		t.Fatal(err)
	}
	qc, err := kgo.NewClient(kgo.SeedBrokers(broker), kgo.ConsumeTopics(topic+"-quarantine"), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer qc.Close()
	gotQ := make(chan bool, 1)
	go func() {
		for ctx.Err() == nil {
			f := qc.PollFetches(ctx)
			for _, r := range f.Records() {
				if string(r.Value) == "{broken" {
					gotQ <- true
					return
				}
			}
		}
	}()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for ctx.Err() == nil {
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM runtime_events WHERE data->>'id'='resilience-valid'`).Scan(&count); err == nil && count == 1 {
			select {
			case <-gotQ:
				return
			case <-ctx.Done():
				t.Fatal("valid event stored, malformed event not quarantined")
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("valid event was not stored after malformed record")
}

func TestPostgresOutageKeepsOffsetUntilRecovery(t *testing.T) {
	dsn, broker := os.Getenv("RESILIENCE_TEST_DSN"), os.Getenv("RESILIENCE_TEST_BROKER")
	if dsn == "" || broker == "" || os.Getenv("RESILIENCE_TEST_PAUSE_POSTGRES") != "1" {
		t.Skip("requires disposable local Kafka and PostgreSQL containers")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := store.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	topic := fmt.Sprintf("resilience-outage-%d", time.Now().UnixNano())
	client, err := kgo.NewClient(kgo.SeedBrokers(broker))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	admin := kadm.NewClient(client)
	if _, err := admin.CreateTopics(ctx, 1, 1, nil, topic, topic+"-quarantine"); err != nil {
		t.Fatal(err)
	}
	c, err := New([]string{broker}, topic, discardPublisher{}, rules.New(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx) }()
	defer func() { cancel(); <-done }()
	// Ensure rules and group are loaded while PostgreSQL is available.
	for !c.rulesLoaded.Load() && ctx.Err() == nil {
		time.Sleep(100 * time.Millisecond)
	}
	if err := exec.Command("podman", "pause", "wolfee-resilience-postgres").Run(); err != nil {
		t.Fatal(err)
	}
	defer exec.Command("podman", "unpause", "wolfee-resilience-postgres").Run()
	raw := []byte(`{"id":"resilience-outage","syscall":"execve","ts":"2026-11-29T00:00:00Z"}`)
	if err := client.ProduceSync(ctx, &kgo.Record{Topic: topic, Value: raw}).FirstErr(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(4 * time.Second)
	offsets, err := admin.FetchOffsets(ctx, consumerGroup)
	if err != nil {
		t.Fatal(err)
	}
	if o, ok := offsets.Lookup(topic, 0); ok && o.At > 0 {
		t.Fatalf("offset advanced during database outage: %d", o.At)
	}
	if err := exec.Command("podman", "unpause", "wolfee-resilience-postgres").Run(); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for ctx.Err() == nil {
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM runtime_events WHERE data->>'id'='resilience-outage'`).Scan(&count); err == nil && count == 1 {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("event was not recovered after PostgreSQL resumed")
}
