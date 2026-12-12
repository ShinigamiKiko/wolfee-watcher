package kafka

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

const runtimeStall = 60 * time.Second

type runtimeProgress struct {
	running      atomic.Bool
	partitions   atomic.Int64
	lastFetch    atomic.Int64
	pending      atomic.Int64
	failedFetch  atomic.Int64
	failedCommit atomic.Int64
}

// Successful Fetch responses include empty partitions. An idle topic is healthy
// without recent records. Group heartbeats alone do not prove delivery progress.
func (p *runtimeProgress) OnBrokerRead(_ kgo.BrokerMetadata, key int16, _ int, _, _ time.Duration, err error) {
	if key == 1 && err == nil {
		p.lastFetch.Store(time.Now().UnixNano())
	}
}

func (p *runtimeProgress) ready(now time.Time) bool {
	if !p.running.Load() || p.partitions.Load() <= 0 {
		return false
	}
	cutoff := now.Add(-runtimeStall).UnixNano()
	for _, v := range []int64{p.failedFetch.Load(), p.failedCommit.Load()} {
		if v > 0 && v <= cutoff {
			return false
		}
	}
	if since := p.pending.Load(); since != 0 {
		return since > cutoff
	}
	return p.lastFetch.Load() > cutoff
}

func (c *Consumer) RuntimeReady() bool {
	return c != nil && c.rulesLoaded.Load() && c.RulesStaleFor() < rulesStaleWarnAfter && c.progress.ready(time.Now())
}

// PollRecords waits indefinitely on an idle topic. After a transient error,
// return periodically to clear the error only if fresh empty Fetch replies
// actually arrived. Group heartbeat traffic is never treated as a fetch.
func (p *runtimeProgress) poll(ctx context.Context, c *kgo.Client, limit int) (kgo.Fetches, bool) {
	if p.failedFetch.Load() == 0 && p.failedCommit.Load() == 0 {
		return c.PollRecords(ctx, limit), false
	}
	poll, stop := context.WithTimeout(ctx, idleCheck)
	defer stop()
	batch := c.PollRecords(poll, limit)
	if batch.Empty() && errors.Is(batch.Err(), context.DeadlineExceeded) && errors.Is(poll.Err(), context.DeadlineExceeded) {
		p.recoverIdle(time.Now())
		return nil, true
	}
	return batch, false
}

const idleCheck = 10 * time.Second

func (p *runtimeProgress) recoverIdle(now time.Time) {
	if p.partitions.Load() > 0 && p.lastFetch.Load() > now.Add(-idleCheck).UnixNano() {
		p.failedFetch.Store(0)
		p.failedCommit.Store(0)
	}
}
