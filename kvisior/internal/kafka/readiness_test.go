package kafka

import (
	"github.com/twmb/franz-go/pkg/kgo"
	"testing"
	"time"
)

func TestRuntimeProgress(t *testing.T) {
	var p runtimeProgress
	p.running.Store(true)
	p.partitions.Store(12)
	if p.ready(time.Now()) {
		t.Fatal("not yet fetching")
	}
	p.OnBrokerRead(kgo.BrokerMetadata{}, 1, 0, 0, 0, nil)
	now := time.Now()
	if !p.ready(now) || p.ready(now.Add(2*runtimeStall)) {
		t.Fatal("empty fetch or lost broker")
	}
	old := now.Add(-2 * runtimeStall).UnixNano()
	p.pending.Store(old)
	if p.ready(now) {
		t.Fatal("stalled record")
	}
	p.pending.Store(now.UnixNano())
	if !p.ready(now) {
		t.Fatal("active record")
	}
	p.failedCommit.Store(old)
	if p.ready(now) {
		t.Fatal("uncommitted offsets")
	}
	p.failedCommit.Store(0)
	p.failedFetch.Store(old)
	if p.ready(now) {
		t.Fatal("failing fetch")
	}
	p.failedFetch.Store(0)
	p.partitions.Store(0)
	if p.ready(now) {
		t.Fatal("revoked group")
	}
}
