package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
	"log/slog"
	"time"
)

func (h *Hub) runAlerts(ctx context.Context, cl *kgo.Client) {
	for !h.alerter.Ready() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	for ctx.Err() == nil {
		fetched := cl.PollRecords(ctx, 256)
		for _, e := range fetched.Errors() {
			if ctx.Err() == nil {
				slog.Warn("alert_fetch_failed", "partition", e.Partition, "error", e.Err)
			}
		}
		fetched.EachRecord(func(r *kgo.Record) {
			// Accept both historic numeric IDs and standalone string IDs.
			var doc struct {
				mapper.UIEvent
				LegacyID json.RawMessage `json:"id"`
			}
			parseErr := json.Unmarshal(r.Value, &doc)
			invalid := parseErr != nil || doc.Syscall == ""
			source := doc.EventID
			if source == "" {
				source = fmt.Sprintf("%s/%d/%d", r.Topic, r.Partition, r.Offset)
			}
			for ctx.Err() == nil {
				wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				var err error
				if invalid {
					// Keep the original in its source topic; the small notice also fits when the input is large.
					notice, _ := json.Marshal(map[string]any{"reason": "invalid_alert_input", "topic": r.Topic, "partition": r.Partition, "offset": r.Offset, "bytes": len(r.Value)})
					err = cl.ProduceSync(wctx, &kgo.Record{Topic: r.Topic + "-quarantine", Key: []byte(source), Value: notice}).FirstErr()
				} else {
					err = h.alerter.Evaluate(wctx, &doc.UIEvent, source)
				}
				cancel()
				if err == nil {
					return
				}
				slog.Error("alert_write_retry", "offset", r.Offset, "error", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		})
		if ctx.Err() == nil {
			if err := cl.CommitUncommittedOffsets(ctx); err != nil {
				slog.Warn("alert_commit_failed", "error", err)
			}
		}
		cl.AllowRebalance()
	}
}
