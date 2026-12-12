package kafka

import (
	"context"
	"strings"
	"testing"

	"github.com/wolfee-watcher/kvisior/internal/rules"
)

func TestSampleOnlyMapperDigests(t *testing.T) {
	digest := "000" + strings.Repeat("a", 61)
	for _, ev := range []map[string]any{{"id": digest}, {"event_id": digest, "id": float64(42)}} {
		if deliverySampleID(ev) != digest {
			t.Fatal("missing sampled digest")
		}
	}
	for _, bad := range []any{nil, 42, digest[:63], "000" + strings.Repeat("!", 61), "100" + digest[3:]} {
		if deliverySampleID(map[string]any{"id": bad}) != "" {
			t.Fatal("unexpected sample")
		}
	}
}

func TestDeliveryOnlyCountsCompletedRecords(t *testing.T) {
	c := &Consumer{matcher: rules.New()}
	if c.processRecord(context.Background(), []byte("bad")) == nil || c.delivery.processed.Load() != 0 {
		t.Fatal("invalid record counted")
	}
	if err := c.processRecord(context.Background(), []byte(`{"syscall":"read","ts":"2026-01-01T00:00:00Z"}`)); err != nil {
		t.Fatal(err)
	}
	if c.delivery.processed.Load() != 1 || c.delivery.selected.Load() != 0 || c.delivery.saved.Load() != 0 || c.delivery.lastProcessed.Load() == 0 || c.delivery.lastEvent.Load() != 1767225600 {
		t.Fatal("unselected event must only count as processed")
	}
}
