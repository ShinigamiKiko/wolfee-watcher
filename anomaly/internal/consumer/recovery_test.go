package consumer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

func restartRecord(sc string, offset int64, at time.Time) *kgo.Record {
	return &kgo.Record{Topic: "events", Partition: 2, Offset: offset, Timestamp: time.Now(), Value: event(map[string]any{
		"namespace": "prod", "pod": "orders-0", "podUID": "uid-0", "containerId": "cid-0",
		"syscall": sc, "pid": 123, "ts": at.Format(time.RFC3339Nano), "padding": strings.Repeat("x", 130),
		"args": map[string]any{"addr": map[string]any{"sa_family": "AF_INET", "sin_addr": "203.0.113.50", "sin_port": 80 + offset}},
	})}
}

func restartBefore(t *testing.T, c *Consumer, live *kgo.Record, previous ...*kgo.Record) {
	t.Helper()
	c.recovery.assign([]int32{2})
	bounds := c.recovery.begin(deliveryFetches(live))
	if len(bounds) != 1 || bounds[2].end != live.Offset {
		t.Fatalf("invalid bounds: %+v", bounds)
	}
	if again := c.recovery.begin(deliveryFetches(live)); len(again) != 0 {
		t.Fatal("same assignment restored twice")
	}
	paused := false
	err := c.readHistory(t.Context(), bounds, func(context.Context, int) kgo.Fetches {
		return deliveryFetches(append(previous, live)...)
	}, func(topic string, p int32) { paused = topic == "events" && p == 2 })
	if err != nil || !paused || c.delivery.recoveryPartitions.Load() != 1 || c.delivery.selected.Load() != 0 || c.delivery.persisted.Load() != 0 {
		t.Fatalf("restore err=%v paused=%v health=%d", err, paused, c.delivery.recoveryPartitions.Load())
	}
}

func TestRestoreBeforeDelayedLiveOffset(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	past := time.Now().UTC().Add(-48 * time.Hour)
	live := restartRecord("execve", 1, past.Add(time.Second))
	restartBefore(t, c, live, restartRecord("memfd_create", 0, past))
	got := c.evaluateRaw(t.Context(), live.Value)
	if len(got) != 1 || got[0].Kind != KindFilelessExec || len(c.memfdSeen) != 0 {
		t.Fatalf("cross-restart match: %+v", got)
	}
}

func TestRestoreConsumedPairInPackedRecord(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	at := time.Now().UTC().Add(-time.Hour)
	packed := runtimewire.Pack([]*kgo.Record{restartRecord("memfd_create", 6, at), restartRecord("execve", 7, at.Add(time.Second))})
	if packed == nil {
		t.Fatal("fixture did not compress")
	}
	packed.Partition, packed.Offset = 2, 0
	restartBefore(t, c, restartRecord("memfd_create", 1, at.Add(2*time.Second)), packed)
	if len(c.memfdSeen) != 0 {
		t.Fatal("consumed pair replayed or live boundary included")
	}
}

func TestRestoreCancelledPrefixDoesNotInstallPartialState(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	at := time.Now().UTC()
	c.recovery.assign([]int32{2})
	bounds := c.recovery.begin(deliveryFetches(restartRecord("execve", 9, at)))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	polls := 0
	err := c.readHistory(ctx, bounds, func(context.Context, int) kgo.Fetches {
		polls++
		if polls > 1 {
			cancel()
			return nil
		}
		return deliveryFetches(restartRecord("memfd_create", 7, at))
	}, func(string, int32) { t.Fatal("unexpected completion") })
	if !errors.Is(err, context.Canceled) || len(c.memfdSeen) != 0 {
		t.Fatalf("partial state applied: %v %v", err, c.memfdSeen)
	}
}

func TestRestoreNetworkWindow(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	at := time.Now().UTC().Add(-time.Hour)
	live := restartRecord("sendto", 5, at.Add(5*time.Second))
	previous := []*kgo.Record{restartRecord("sendto", 0, at.Add(-recoveryWindow))}
	for i := int64(1); i <= 4; i++ {
		previous = append(previous, restartRecord("sendto", i, at.Add(time.Duration(i)*time.Second)))
	}
	restartBefore(t, c, live, previous...)
	if windows, hits := c.recon.Stats(); windows != 1 || hits != 4 {
		t.Fatalf("windows=%d hits=%d", windows, hits)
	}
	got := c.evaluateRaw(t.Context(), live.Value)
	if len(got) != 1 || got[0].Kind != KindPortScan {
		t.Fatalf("lost network history: %+v", got)
	}
}

func TestRestoreTruncatedHistoryIsVisible(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	at := time.Now().UTC()
	c.recovery.assign([]int32{2})
	bounds := c.recovery.begin(deliveryFetches(restartRecord("execve", recoveryOffsets+1, at)))
	err := c.readHistory(t.Context(), bounds, func(context.Context, int) kgo.Fetches {
		return deliveryFetches(restartRecord("memfd_create", recoveryOffsets, at))
	}, func(string, int32) {})
	if err != nil || c.delivery.recoveryIncomplete.Load() != 1 || c.delivery.recoveryPartitions.Load() != 0 || len(c.memfdSeen) != 1 {
		t.Fatalf("restore err=%v partial=%d", err, c.delivery.recoveryIncomplete.Load())
	}
}

type historyLookup func(context.Context, kmsg.Request) (kmsg.Response, error)

func (f historyLookup) Request(ctx context.Context, req kmsg.Request) (kmsg.Response, error) {
	return f(ctx, req)
}

func TestHistoryOffsetsSparseAndBusyPartitions(t *testing.T) {
	cutoff := time.Now().Add(-24 * time.Hour)
	wanted := map[int32]*historyPrefix{
		1: {topic: "events", end: 100000, cutoff: cutoff},
		2: {topic: "events", end: 100000, cutoff: cutoff.Add(-time.Hour)},
		3: {topic: "events", end: 100000, cutoff: cutoff},
	}
	lookup := historyLookup(func(_ context.Context, r kmsg.Request) (kmsg.Response, error) {
		req := r.(*kmsg.ListOffsetsRequest)
		if len(req.Topics) != 1 || len(req.Topics[0].Partitions) != 3 {
			t.Fatal(req)
		}
		for _, p := range req.Topics[0].Partitions {
			if p.Timestamp != wanted[p.Partition].cutoff.Add(-10*time.Second).UnixMilli() {
				t.Fatal(p)
			}
		}
		return &kmsg.ListOffsetsResponse{Topics: []kmsg.ListOffsetsResponseTopic{{Topic: "events", Partitions: []kmsg.ListOffsetsResponseTopicPartition{
			{Partition: 1, Offset: 99990}, {Partition: 2, Offset: 70000}, {Partition: 3, Offset: 99999, ErrorCode: 1},
		}}}}, nil
	})
	offsets := historyOffsets(t.Context(), lookup, wanted)["events"]
	for p, want := range map[int32]int64{1: 99989, 2: 100000 - recoveryOffsets, 3: 100000 - recoveryOffsets} {
		if offsets[p] != kgo.NewOffset().At(want) {
			t.Fatalf("partition %d: %v", p, offsets[p])
		}
	}
}

func TestAnomalyHistorySeekIntegration(t *testing.T) {
	broker := os.Getenv("ANOMALY_TEST_BROKER")
	if broker == "" {
		t.Skip("requires isolated Kafka")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client, err := kgo.NewClient(kgo.SeedBrokers(broker), kgo.AllowAutoTopicCreation(), kgo.RecordPartitioner(kgo.ManualPartitioner()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	topic := fmt.Sprintf("recovery-test-%d", time.Now().UnixNano())
	at := time.Now().Add(-time.Hour)
	produce := func(sc string, ts time.Time) *kgo.Record {
		r := restartRecord(sc, 0, ts)
		r.Topic, r.Partition, r.Timestamp = topic, 0, ts
		if err := client.ProduceSync(ctx, r).FirstErr(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	produce("read", at.Add(-10*time.Minute))
	produce("read", at.Add(-8*time.Minute))
	produce("memfd_create", at)
	live := produce("execve", at.Add(time.Second))
	c := testConsumer()
	defer c.recon.Stop()
	c.recovery.clientOptions = []kgo.Opt{kgo.SeedBrokers(broker)}
	c.recovery.assign([]int32{0})
	c.restoreContext(ctx, kgo.Fetches{{Topics: []kgo.FetchTopic{{Topic: topic, Partitions: []kgo.FetchPartition{{Partition: 0, Records: []*kgo.Record{live}}}}}}})
	if c.delivery.recoveryPartitions.Load() != 1 || c.delivery.recoveryIncomplete.Load() != 0 {
		t.Fatal("failed to restore a complete partition")
	}
	if got := c.evaluateRaw(ctx, live.Value); len(got) != 1 || got[0].Kind != KindFilelessExec {
		t.Fatalf("history did not reach live boundary: %+v", got)
	}
}
