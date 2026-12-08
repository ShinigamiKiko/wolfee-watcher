package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func sampleCalls(t *testing.T, n int) ([]*mapper.UIEvent, []*kgo.Record) {
	t.Helper()
	at := time.Unix(1800000000, 0).UTC()
	events := make([]*mapper.UIEvent, 0, n)
	records := make([]*kgo.Record, 0, n)
	for i := 0; i < n; i++ {
		e := &mapper.UIEvent{Ts: at.Add(time.Duration(i) * time.Microsecond), Syscall: "connect", Cmdline: "/usr/bin/service --watch", Process: "service", ContainerID: strings.Repeat("a", 64), Namespace: "delivery-test", Pod: "probe", PID: 100 + i, Args: map[string]any{"port": 8000 + i, "message": "same executable, distinct syscall arguments", "seq": json.Number("9007199254740993")}}
		e.EventID = fmt.Sprintf("event-%d", i)
		e.ID = 9007199254740993 + int64(i)
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
		records = append(records, &kgo.Record{Key: []byte(e.Namespace + "/" + e.Pod), Value: data})
	}
	return events, records
}
func TestRepeatGroupContract(t *testing.T) {
	events, records := sampleCalls(t, 150)
	var cache repeatGroups
	got, pending := cache.pack(events, records)
	if len(got) != 4 || got[0] != records[0] {
		t.Fatalf("first record / frame count: %d", len(got))
	}
	index := 0
	for off, r := range got {
		r.Offset = int64(off)
		err := runtimewire.Visit(r, func(child *kgo.Record) error {
			if !bytes.Equal(child.Value, records[index].Value) || !bytes.Equal(child.Key, records[index].Key) {
				t.Fatalf("changed call %d", index)
			}
			index++
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if index != len(events) {
		t.Fatal(index)
	}
	// Failed produce: no remembered first event. A successful produce lets a
	// following input batch start directly with a packed record.
	failed, _ := cache.pack(events[:2], records[:2])
	if len(failed) != 2 {
		t.Fatal("unacknowledged first event remembered")
	}
	cache.remember(pending)
	repeated, _ := cache.pack(events[:2], records[:2])
	if len(repeated) != 1 {
		t.Fatal("cross-batch first call not remembered")
	}
	next := *events[0]
	next.Ts = next.Ts.Add(5 * time.Minute)
	for _, change := range []func(*mapper.UIEvent){func(e *mapper.UIEvent) { e.Syscall = "read" }, func(e *mapper.UIEvent) { e.Cmdline += " x" }, func(e *mapper.UIEvent) { e.Process += "x" }, func(e *mapper.UIEvent) { e.ContainerID += "x" }, func(e *mapper.UIEvent) { e.Ts = next.Ts }} {
		other := *events[0]
		change(&other)
		first, _ := repeatKey(events[0])
		second, _ := repeatKey(&other)
		if first == second {
			t.Fatal("distinct group merged")
		}
	}
}
func TestInterleavedCallsKeepOrder(t *testing.T) {
	events, raw := sampleCalls(t, 40)
	for i, e := range events {
		if i%2 == 1 {
			e.Syscall = "openat"
			e.Cmdline = "/tmp/cache"
		}
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		raw[i].Value = data
	}
	var groups repeatGroups
	records, _ := groups.pack(events, raw)
	if len(records) != 3 {
		t.Fatalf("alternating repeats used %d Kafka records", len(records))
	}
	i := 0
	for _, r := range records {
		err := runtimewire.Visit(r, func(child *kgo.Record) error {
			if !bytes.Equal(child.Value, raw[i].Value) {
				t.Fatalf("out of order at %d", i)
			}
			i++
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if i != len(raw) {
		t.Fatal(i)
	}
}

func TestPackedTopicReplay(t *testing.T) {
	broker, base := os.Getenv("PACK_TEST_BROKER"), os.Getenv("PACK_TEST_TOPIC_PREFIX")
	if broker == "" || base == "" {
		t.Skip("requires two isolated Kafka topics")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	events, raw := sampleCalls(t, 2048)
	for _, variant := range []string{"before", "after"} {
		topic := base + "-" + variant
		var groups repeatGroups
		physicalExpected := 0
		opts := []kgo.Opt{kgo.SeedBrokers(broker), kgo.DefaultProduceTopic(topic), kgo.RequiredAcks(kgo.AllISRAcks())}
		if variant == "after" {
			opts = append(opts, kgo.ProducerBatchCompression(kgo.ZstdCompression()))
		}
		cl, err := kgo.NewClient(opts...)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(raw); i += 128 {
			end := min(i+128, len(raw))
			records := raw[i:end]
			if variant == "after" {
				var keys map[[32]byte]bool
				records, keys = groups.pack(events[i:end], records)
				groups.remember(keys)
			}
			physicalExpected += len(records)
			batch := make([]*kgo.Record, 0, end-i)
			for _, r := range records {
				batch = append(batch, &kgo.Record{Key: r.Key, Value: r.Value})
			}
			if err := cl.ProduceSync(ctx, batch...).FirstErr(); err != nil {
				cl.Close()
				t.Fatal(err)
			}
		}
		cl.Close()
		for pass := 0; pass < 2; pass++ {
			rd, err := kgo.NewClient(kgo.SeedBrokers(broker), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
			if err != nil {
				t.Fatal(err)
			}
			seen, physical := 0, 0
			for seen < len(raw) {
				fetch := rd.PollFetches(ctx)
				if errs := fetch.Errors(); len(errs) > 0 {
					rd.Close()
					t.Fatal(errs)
				}
				physical += fetch.NumRecords()
				runtimewire.Each(fetch, func(r *kgo.Record) {
					if seen >= len(raw) || !bytes.Equal(raw[seen].Value, r.Value) {
						t.Fatalf("replay mismatch %s pass %d at %d", variant, pass, seen)
					}
					seen++
				})
			}
			rd.Close()
			if seen != len(raw) || physical != physicalExpected {
				t.Fatalf("%d / %d", seen, physical)
			}
			t.Logf("%s pass=%d calls=%d kafka_records=%d", variant, pass, seen, physical)
		}
	}
}
