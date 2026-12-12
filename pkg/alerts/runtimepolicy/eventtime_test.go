package runtimepolicy

import (
	"testing"
	"time"
)

func TestEventTimePolicyBoundary(t *testing.T) {
	active := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	before := active.Add(-time.Hour)
	m := New()
	m.Replace([]Rule{{ID: "rule", Syscall: "read", ActiveFrom: active}})
	for _, tt := range []struct {
		name         string
		ts, legacy   any
		broker, want time.Time
	}{
		{"sourceWins", before.Format(time.RFC3339Nano), active.Format(time.RFC3339Nano), active, before},
		{"legacy", nil, before.Format(time.RFC3339Nano), active, before},
		{"invalidPrimary", "bad", before.Format(time.RFC3339Nano), active, before},
		{"invalidBoth", "bad", false, before, before},
		{"broker", nil, nil, before, before},
		{"exactBoundary", nil, nil, active, active},
		{"epochFraction", float64(active.Unix()) - 0.25, nil, active, active.Add(-250 * time.Millisecond)},
		{"legacyEpoch", nil, float64(before.Unix()), active, before},
		{"noClock", nil, nil, time.Time{}, time.Time{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ev := map[string]any{"syscall": "read", "ts": tt.ts, "timestamp": tt.legacy}
			got := EventTime(ev, tt.broker)
			if !got.Equal(tt.want) {
				t.Fatalf("timestamp=%v, expected %v", got, tt.want)
			}
			matched := len(m.MatchAt(ev, tt.broker)) == 1
			if matched != (!tt.want.IsZero() && !tt.want.Before(active)) {
				t.Fatalf("matched=%v timestamp=%v", matched, got)
			}
		})
	}
}

func TestUnknownTimeRequiresUnboundedRule(t *testing.T) {
	m := New()
	m.Replace([]Rule{{ID: "new", Syscall: "read", ActiveFrom: time.Now()}, {ID: "legacy", Syscall: "read"}})
	hits := m.Match(map[string]any{"syscall": "read"})
	if len(hits) != 1 || hits[0].RuleID != "legacy" {
		t.Fatalf("expected unbounded legacy rule only: %+v", hits)
	}
}
