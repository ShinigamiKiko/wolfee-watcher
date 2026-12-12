package hub

import (
	"bytes"
	"context"
	"errors"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"os"
	"path/filepath"
	"testing"
)

func TestIsolatePackedKafkaFailureAndTrackSuccess(t *testing.T) {
	base := t.TempDir()
	t.Setenv("DELIVERY_SPOOL_DIR", base)
	h := &Hub{packRepeats: true}
	events, _ := sampleCalls(t, 6)
	var retries int
	var poison []byte
	h.produceResults = func(_ context.Context, records ...*kgo.Record) kgo.ProduceResults {
		if len(records) > 1 {
			children, err := runtimewire.Decode(records[1].Value)
			if len(records) != 2 || err != nil || len(children) != 5 {
				t.Fatalf("expected packed retry, got %d,%d %v", len(records), len(children), err)
			}
			return kgo.ProduceResults{{Record: records[1], Err: kerr.MessageTooLarge}, {Record: records[0]}}
		}
		retries++
		var err error
		if bytes.Contains(records[0].Value, []byte("event-3")) {
			err = kerr.InvalidRecord
			poison = records[0].Value
		}
		if bytes.Contains(records[0].Value, []byte("event-4")) {
			err = kerr.NetworkException
		}
		return kgo.ProduceResults{{Record: records[0], Err: err}}
	}
	ack := map[int]bool{}
	err := h.PublishTracked(context.Background(), events, func(i int, rejected bool) { ack[i] = rejected })
	if !errors.Is(err, kerr.NetworkException) || len(ack) != 5 || retries != 5 || !ack[3] || h.PublishedQuarantineCount() != 1 || h.cntPassed.Load() != 4 {
		t.Fatalf("ack=%v retries=%d err=%v", ack, retries, err)
	}
	if _, ok := ack[4]; ok {
		t.Fatal("transient failure acknowledged")
	}
	files, _ := filepath.Glob(filepath.Join(base, "tracee-publish-quarantine", "*.raw"))
	if len(files) != 1 {
		t.Fatalf("unconfirmed quarantine %v", files)
	}
	quarantined, err := os.ReadFile(files[0])
	if err != nil || !bytes.Equal(quarantined, poison) {
		t.Fatal("lost original rejected payload")
	}
}

func TestUnwritableQuarantineNeverAcknowledges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-directory")
	if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DELIVERY_SPOOL_DIR", path)
	h := &Hub{produceRecords: func(context.Context, ...*kgo.Record) error { return kerr.InvalidRecord }}
	events, _ := sampleCalls(t, 1)
	if err := h.PublishTracked(context.Background(), events, func(int, bool) { t.Fatal("quarantine not durable") }); err == nil {
		t.Fatal("expected write error")
	}
}
