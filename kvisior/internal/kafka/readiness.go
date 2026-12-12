package kafka

import (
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
