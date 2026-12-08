package kafka

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"log/slog"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/events"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
)

func eventKindFromMap(ev map[string]any, sc string) events.Kind {
	if raw, ok := ev["event_kind"].(string); ok && raw != "" {
		return events.Kind(raw)
	}
	return events.KindFor(sc)
}

func WarmWatchRing(ctx context.Context, brokers []string, topic string, mgr *podwatch.Manager) {
	watches := mgr.Watches()
	if len(watches) == 0 {
		return
	}

	type podMeta struct {
		selected map[string]bool
		since    time.Time
	}
	podMap := make(map[string]podMeta, len(watches))
	earliest := time.Now()
	for key, snap := range watches {
		m := make(map[string]bool, len(snap.Syscalls)+len(snap.LSMHooks)+len(snap.Tracepoints))
		for _, sc := range snap.Syscalls {
			m[string(events.Syscall)+"/"+sc] = true
		}
		for _, sc := range snap.LSMHooks {
			m[string(events.LSMHook)+"/"+sc] = true
		}
		for _, sc := range snap.Tracepoints {
			m[string(events.Tracepoint)+"/"+sc] = true
		}
		podMap[key] = podMeta{selected: m, since: snap.Since}
		if snap.Since.Before(earliest) {
			earliest = snap.Since
		}
	}

	cl, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AfterMilli(earliest.UnixMilli())),
		kgo.FetchMaxWait(time.Second),
	)
	if err != nil {
		slog.Error("backfill_client_failed", "component", "kvisior/backfill", "error", err)
		return
	}
	defer cl.Close()

	wctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	start := time.Now()
	added := 0
	caughtUpAfter := time.Now().Add(-2 * time.Second)

	for wctx.Err() == nil {
		fetches := cl.PollFetches(wctx)
		if fetches.IsClientClosed() {
			break
		}
		if errs := fetches.Errors(); len(errs) > 0 {
			for _, fe := range errs {
				if !errors.Is(fe.Err, context.Canceled) && !errors.Is(fe.Err, context.DeadlineExceeded) {
					slog.Error("backfill_fetch_failed", "component", "kvisior/backfill", "error", fe.Err)
				}
			}
			break
		}

		empty := true
		done := false
		runtimewire.Each(fetches, func(rec *kgo.Record) {
			empty = false
			var ev map[string]any
			if json.Unmarshal(rec.Value, &ev) != nil {
				return
			}
			ns, _ := ev["namespace"].(string)
			pod, _ := ev["pod"].(string)
			podUID, _ := ev["pod_uid"].(string)
			if podUID == "" {
				podUID, _ = ev["podUID"].(string)
			}
			sc, _ := ev["syscall"].(string)
			if ns == "" || pod == "" || sc == "" {
				return
			}
			key := ns + "/" + pod
			meta, ok := podMap[key]
			kind := eventKindFromMap(ev, sc)
			if !ok || !meta.selected[string(kind)+"/"+sc] {
				return
			}

			if rec.Timestamp.Before(meta.since) {
				return
			}
			mgr.Add(ns, pod, podUID, kind, sc, json.RawMessage(rec.Value), rec.Timestamp)
			added++
			if rec.Timestamp.After(caughtUpAfter) {
				done = true
			}
		})

		if empty || done {
			break
		}
	}

	slog.Info("backfill_done", "component", "kvisior/backfill", "added", added, "elapsed", time.Since(start).Round(time.Second))
}
