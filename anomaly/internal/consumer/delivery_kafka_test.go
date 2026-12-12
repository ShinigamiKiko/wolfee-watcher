package consumer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/anomaly-detector/internal/baseline"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

func deliveryFrame(t *testing.T, topic string) *kgo.Record {
	t.Helper()
	// Healthy siblings are deliberately filtered, as they belong to Kubernetes.
	good := &kgo.Record{Topic: topic, Value: []byte("{\"namespace\":\"kube-system\",\"pod\":\"" + strings.Repeat("x", 130) + "\",\"syscall\":\"connect\"}")}
	bad := &kgo.Record{Topic: topic, Value: []byte("{")}
	packed := runtimewire.Pack([]*kgo.Record{good, bad, good})
	if packed == nil {
		t.Fatal("fixture did not compress")
	}
	return packed
}

func deliveryFetches(records ...*kgo.Record) kgo.Fetches {
	return kgo.Fetches{{Topics: []kgo.FetchTopic{{Topic: "events", Partitions: []kgo.FetchPartition{{Partition: 2, Records: records}}}}}}
}

func deliveryHeaders(r *kgo.Record) map[string]string {
	out := map[string]string{}
	for _, h := range r.Headers {
		out[h.Key] = string(h.Value)
	}
	return out
}

func TestDeliveryBatchWaitsForDLQFlushAndCommit(t *testing.T) {
	c := &Consumer{cluster: "demo", dlqTopic: "rejected"}
	frame := deliveryFrame(t, "events")
	frame.Partition = 2
	frame.Offset = 5
	corrupt := &kgo.Record{Topic: "events", Partition: 2, Offset: 6, Value: []byte("\x00ww.tracee/1\n")}
	fetches := deliveryFetches(frame, corrupt)
	var steps []string
	var dlqs, flushes, commits int
	transient := errors.New("temporary")
	produce := func(ctx context.Context, r *kgo.Record) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("missing deadline")
		}
		h := deliveryHeaders(r)
		if r.Topic != "rejected" || h["source"] != "anomaly-v1" || h["cluster"] != "demo" || h["source_topic"] != "events" || h["source_partition"] != "2" {
			t.Fatalf("headers %v", h)
		}
		steps = append(steps, h["source_member"]+"/"+h["reason"])
		dlqs++
		if dlqs == 1 {
			return transient
		}
		return nil
	}
	flush := func(context.Context) error {
		steps = append(steps, "flush")
		flushes++
		if flushes == 1 {
			return transient
		}
		return nil
	}
	commit := func(context.Context) error {
		steps = append(steps, "commit")
		commits++
		if commits == 1 {
			return transient
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.deliverBatch(ctx, fetches, flush, commit, produce); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(steps, ","); got != "5.1/malformed_json,5.1/malformed_json,6/malformed_frame,flush,flush,commit,commit" {
		t.Fatal(got)
	}
	_, s := c.DeliveryHealth()
	for key, want := range map[string]int64{"malformed": 2, "quarantined": 2, "quarantine_failures": 1, "flush_errors": 1, "commits": 1, "commit_errors": 1, "processed": 4, "pending_seconds": 0} {
		if s[key] != want {
			t.Fatalf("%s=%v want %v", key, s[key], want)
		}
	}
}

func TestDeliveryAbortNeverCommits(t *testing.T) {
	for _, stage := range []string{"quarantine", "flush"} {
		t.Run(stage, func(t *testing.T) {
			c := &Consumer{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			produce := func(context.Context, *kgo.Record) error {
				if stage == "quarantine" {
					cancel()
					return context.Canceled
				}
				return nil
			}
			flush := func(context.Context) error {
				if stage != "flush" {
					t.Fatal("early flush")
				}
				cancel()
				return context.Canceled
			}
			commit := func(context.Context) error { t.Fatal("early commit"); return nil }
			err := c.deliverBatch(ctx, deliveryFetches(deliveryFrame(t, "test")), flush, commit, produce)
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
}

func TestDeliveryHealthIdleAndStalled(t *testing.T) {
	c := &Consumer{}
	assertReady := func(want bool) {
		t.Helper()
		if ready, stats := c.DeliveryHealth(); ready != want {
			t.Fatalf("ready=%v want=%v stats=%v", ready, want, stats)
		}
	}
	assertReady(false)
	c.delivery.running.Store(true)
	assertReady(false)
	c.delivery.assigned.Store(1)
	c.delivery.OnBrokerRead(kgo.BrokerMetadata{}, 1, 0, 0, 0, nil)
	assertReady(true)
	old := time.Now().Add(-2 * stallThreshold).UnixNano()
	c.lastRecordAt.Store(old)
	assertReady(true)
	c.delivery.pendingSince.Store(old)
	assertReady(false)
	c.delivery.pendingSince.Store(0)
	c.delivery.brokerAt.Store(old)
	assertReady(false)
	c.delivery.OnBrokerRead(kgo.BrokerMetadata{}, 1, 0, 0, 0, nil)
	assertReady(true)
	c.delivery.assigned.Store(0)
	assertReady(false)
}

func TestDeliveryRetryClassification(t *testing.T) {
	for code, want := range map[string]string{"22021": "22021", "22P05": "22P05", "08003": "", "42P01": "", "40001": "", "23505": ""} {
		err := fmt.Errorf("statement: %w", &pgconn.PgError{Code: code})
		if got := rejectReason(err); got != want {
			t.Fatalf("%s = %s want %s", code, got, want)
		}
	}
	c := &Consumer{}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := c.retry(ctx, "commit", &c.delivery.commitErrors, nil, func(context.Context) error { return kerr.IllegalGeneration }); !lostGeneration(err) {
		t.Fatal(err)
	}
	t.Setenv("KAFKA_DLQ_TOPIC", "events")
	if quarantineTopic("events") == "events" {
		t.Fatal("topic loop")
	}
}

// Requires a disposable broker with topic auto-creation enabled; the group
// name is intentionally identical to the real consumer. Never use a shared cluster.
func TestAnomalyKafkaQuarantineIntegration(t *testing.T) {
	broker := os.Getenv("ANOMALY_TEST_BROKER")
	if broker == "" {
		t.Skip("requires isolated Kafka")
	}
	t.Setenv("KAFKA_DLQ_TOPIC", "")
	ctx, stop := context.WithTimeout(context.Background(), 45*time.Second)
	defer stop()
	topic := fmt.Sprintf("anomaly-test-%d", time.Now().UnixNano())
	client, err := kgo.NewClient(kgo.SeedBrokers(broker), kgo.AllowAutoTopicCreation(), kgo.ConsumeTopics(topic+"-quarantine"), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	frame := deliveryFrame(t, topic)
	if err := client.ProduceSync(ctx, frame).FirstErr(); err != nil {
		t.Fatal(err)
	}
	c := NewForCluster(ctx, []string{broker}, topic, nil, baseline.New(ctx, nil, time.Hour), nil, nil, nil, "test", nil)
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	defer func() { stop(); <-done; c.Close(); c.recon.Stop() }()
	for c.delivery.commits.Load() == 0 {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	if got := c.kafka.CommittedOffsets()[topic][frame.Partition].Offset; got != frame.Offset+1 {
		t.Fatalf("committed %d, original offset %d", got, frame.Offset)
	}
	records := client.PollRecords(ctx, 1).Records()
	if len(records) != 1 || string(records[0].Value) != "{" || deliveryHeaders(records[0])["source_member"] != fmt.Sprintf("%d.1", frame.Offset) {
		t.Fatalf("bad quarantine for offset %d", frame.Offset)
	}
	if ready, stats := c.DeliveryHealth(); !ready || stats["processed"] != int64(3) || stats["quarantined"] != int64(1) {
		t.Fatalf("delivery %v", stats)
	}
}

func TestQuarantineLateAckDoesNotResend(t *testing.T) {
	var ack func(*kgo.Record, error)
	calls := 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	send := confirmedProducer(func(_ context.Context, _ *kgo.Record, done func(*kgo.Record, error)) {
		calls++
		ack = done
		cancel()
	})
	r := &kgo.Record{}
	if err := send(ctx, r); !errors.Is(err, context.Canceled) {
		t.Fatalf("unconfirmed produce: %v", err)
	}
	ack(r, nil)
	wait, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := send(wait, r); err != nil || calls != 1 {
		t.Fatalf("late ack: calls=%d err=%v", calls, err)
	}
}

func TestInvalidBaselineIdentityQuarantinedBeforeLearning(t *testing.T) {
	c := &Consumer{dlqTopic: "rejected"}
	records := deliveryFetches(
		&kgo.Record{Value: []byte(`{"namespace":"demo","pod":"worker","syscall":"execve","args":{"pathname":"bad\u0000path"}}`)},
		&kgo.Record{Value: []byte(`{"namespace":"kube-system","execpath":"literal\\u0000path"}`)},
	)
	var steps []string
	err := c.deliverBatch(context.Background(), records,
		func(context.Context) error { steps = append(steps, "flush"); return nil },
		func(context.Context) error { steps = append(steps, "commit"); return nil },
		func(_ context.Context, r *kgo.Record) error {
			steps = append(steps, deliveryHeaders(r)["reason"])
			return nil
		})
	if got := strings.Join(steps, ","); err != nil || got != "invalid_baseline_text,flush,commit" {
		t.Fatalf("steps %q err %v", got, err)
	}
}
