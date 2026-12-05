package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/wolfee-watcher/sentry-audit/internal/logtail"
	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

func TestPolicySink(t *testing.T) {
	var records []logtail.Record
	err := json.Unmarshal([]byte(`[{"eventUid":"ordinary"},{"eventUid":"hit","blockPolicyHits":[{"policy":"one","index":1},{"policy":"two","index":0}]}]`), &records)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	var deliveryErr error
	sink := policySink(func(_ context.Context, batch []json.RawMessage) error {
		calls++
		if len(batch) != 1 {
			t.Fatalf("unexpected batch size %d", len(batch))
		}
		var rec logtail.Record
		if err := json.Unmarshal(batch[0], &rec); err != nil || rec.EventUID != "hit" || len(rec.PolicyHits) != 2 {
			t.Fatalf("unexpected forwarded record: %+v (%v)", rec, err)
		}
		return deliveryErr
	})
	ctx := context.Background()
	if err := sink(ctx, records[:1]); err != nil || calls != 0 {
		t.Fatalf("ordinary audit was forwarded: %v", err)
	}
	if err := sink(ctx, records); err != nil || calls != 1 {
		t.Fatalf("mixed batch was not delivered: %v", err)
	}
	deliveryErr = errors.New("temporary")
	if err := sink(ctx, records); !errors.Is(err, deliveryErr) {
		t.Fatalf("lost retryable error: %v", err)
	}
	deliveryErr = webhook.ErrPermanent
	if err := sink(ctx, records); !errors.Is(err, logtail.ErrRejected) {
		t.Fatalf("lost permanent error: %v", err)
	}
}
