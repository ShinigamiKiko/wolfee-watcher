package kafka

import (
	"bytes"
	"context"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/agentwire"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"time"
)

func newAgentConsumer(seeds []string, topic string, dial kgo.Opt) (*kgo.Client, error) {
	const size = agentwire.BatchBytes + 65536
	return kgo.NewClient(kgo.SeedBrokers(seeds...), dial, kgo.ConsumerGroup("wolfee-hub-agent-v1"), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()), kgo.DisableAutoCommit(), kgo.BlockRebalanceOnPoll(), kgo.FetchMaxPartitionBytes(size), kgo.FetchMaxBytes(size), kgo.BrokerMaxReadBytes(size+65536), kgo.ProducerBatchMaxBytes(agentwire.BatchBytes), kgo.BrokerMaxWriteBytes(size))
}

func consumeAgents(ctx context.Context, c *kgo.Client, cluster string, key, auditKey []byte, routes http.Handler) {
	defer c.CloseAllowingRebalance()
	for ctx.Err() == nil {
		batch := c.PollRecords(ctx, 1)
		for _, e := range batch.Errors() {
			if ctx.Err() == nil {
				slog.Warn("agent_fetch_failed", "cluster", cluster, "error", e.Err)
			}
		}
		for _, r := range batch.Records() {
			// Retry the same offset before polling again. An unavailable store must not advance the queue.
			for ctx.Err() == nil {
				ok := true
				if agentwire.Verified(key, cluster, r) || agentwire.VerifiedAudit(auditKey, cluster, r) {
					req, _ := http.NewRequestWithContext(clusterctx.WithAuthenticatedAgent(ctx, cluster), "POST", string(r.Key), bytes.NewReader(r.Value))
					req.Header.Set("Content-Type", "application/json")
					out := httptest.NewRecorder()
					routes.ServeHTTP(out, req)
					switch {
					case out.Code >= 200 && out.Code < 300:
					case out.Code >= 400 && out.Code < 500 && out.Code != 429:
						rejected := &kgo.Record{Topic: r.Topic + "-quarantine", Key: r.Key, Value: r.Value}
						ok = c.ProduceSync(ctx, rejected).FirstErr() == nil
						slog.Warn("agent_payload_rejected", "cluster", cluster, "path", string(r.Key), "offset", r.Offset, "status", out.Code)
					default:
						ok = false
						slog.Warn("agent_delivery_retry", "cluster", cluster, "path", string(r.Key), "offset", r.Offset, "status", out.Code)
					}
				} else {
					slog.Warn("agent_record_unauthenticated", "cluster", cluster, "offset", r.Offset)
				}
				if ok {
					for ctx.Err() == nil {
						if err := c.CommitRecords(ctx, r); err == nil {
							break
						}
						if !agentRetry(ctx) {
							return
						}
					}
					break
				}
				if !agentRetry(ctx) {
					return
				}
			}
		}
		c.AllowRebalance()
	}
}
func agentRetry(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(2 * time.Second):
		return true
	}
}
