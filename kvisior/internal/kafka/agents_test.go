package kafka

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/kvisior/internal/agentwire"
)

func agentHeader(r *kgo.Record, name string) string {
	for _, h := range r.Headers {
		if h.Key == name {
			return string(h.Value)
		}
	}
	return ""
}

func agentTestRoute(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if bytes.Contains(body, []byte("bad")) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func TestAgentQuarantineWaitsForAck(t *testing.T) {
	for _, accept := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		ack, committed := false, false
		r := &kgo.Record{Topic: "agents", Partition: 3, Offset: 11, Key: []byte("/internal/alert-log"), Value: []byte("unverified")}
		a := agentReceiver{cluster: "demo", stats: &agentDelivery{}, produce: func(_ context.Context, out *kgo.Record, fn func(*kgo.Record, error)) {
			if out.Topic != "agents-quarantine" || agentHeader(out, "source_member") != "11" || agentHeader(out, "source_partition") != "3" || agentHeader(out, "reason") != "unverified" || !bytes.Equal(out.Value, r.Value) {
				t.Fatal("missing quarantine evidence")
			}
			if !accept {
				cancel()
				return
			}
			ack = true
			fn(out, nil)
		}, commit: func(_ context.Context, rs ...*kgo.Record) error {
			if !ack || len(rs) != 1 || rs[0] != r {
				t.Fatal("commit before quarantine ACK")
			}
			committed = true
			return nil
		}}
		err := a.consume(ctx, r)
		cancel()
		if (err == nil) != accept || committed != accept || a.stats.unauthenticated.Load() != 1 || (a.stats.quarantined.Load() == 1) != accept {
			t.Fatalf("accept=%v committed=%v error=%v", accept, committed, err)
		}
	}
}

func TestAgentIncompleteJSON(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	r := agentwire.Record(key, "demo", "agents", agentwire.AuditLogPath, []byte(`{"records":[`))
	a := agentReceiver{cluster: "demo", auditKey: key, stats: &agentDelivery{}, produce: func(_ context.Context, out *kgo.Record, fn func(*kgo.Record, error)) {
		if agentHeader(out, "reason") != "invalid_json" || !bytes.Equal(out.Value, r.Value) {
			t.Fatal("expected intact incomplete batch")
		}
		fn(out, nil)
	}, commit: func(context.Context, ...*kgo.Record) error { return nil }}
	if err := a.consume(t.Context(), r); err != nil || a.stats.quarantined.Load() != 1 || a.stats.commits.Load() != 1 {
		t.Fatalf("incomplete record: %v", err)
	}
}

func TestAgentRetriesBeforeCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	key := bytes.Repeat([]byte{1}, 32)
	r := agentwire.Record(key, "demo", "agents", "/internal/alert-log", []byte("{}"))
	stats := &agentDelivery{}
	calls, commits := 0, 0
	a := agentReceiver{cluster: "demo", key: key, stats: stats, routes: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}), commit: func(_ context.Context, batch ...*kgo.Record) error {
		commits++
		if calls != 2 || len(batch) != 1 || batch[0] != r {
			t.Fatal("commit before successful delivery")
		}
		if commits == 1 {
			return kerr.NotCoordinator
		}
		return nil
	}}
	if err := a.consume(ctx, r); err != nil || calls != 2 || commits != 2 || stats.retries.Load() != 2 || stats.delivered.Load() != 1 || stats.commits.Load() != 1 {
		t.Fatalf("calls=%d commits=%d error=%v", calls, commits, err)
	}
}

func TestAgentBadMemberIsolation(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for path, field := range map[string]string{"/internal/push/audit": "events", agentwire.AuditLogPath: "records", "/internal/alert-log": "alerts", "/internal/push/histories": "histories"} {
		body := []byte(fmt.Sprintf(`{"%s":[{"id":"one"},{"id":"bad"},{"id":"two"}]}`, field))
		r := agentwire.Record(key, "demo", "agents", path, body)
		r.Offset = 9
		stats := &agentDelivery{}
		a := agentReceiver{cluster: "demo", key: key, auditKey: key, routes: http.HandlerFunc(agentTestRoute), stats: stats, produce: func(_ context.Context, out *kgo.Record, fn func(*kgo.Record, error)) {
			if agentHeader(out, "reason") != "http_400" || agentHeader(out, "source_member") != "9.1" || string(out.Value) != fmt.Sprintf(`{"%s":[{"id":"bad"}]}`, field) {
				t.Fatalf("incorrect member: %+v", out)
			}
			fn(out, nil)
		}, commit: func(_ context.Context, rs ...*kgo.Record) error {
			if stats.delivered.Load() != 2 || stats.quarantined.Load() != 1 {
				t.Fatal("partial batch committed")
			}
			return nil
		}}
		if err := a.consume(t.Context(), r); err != nil || stats.commits.Load() != 1 {
			t.Fatalf("%s err=%v commits=%d", path, err, stats.commits.Load())
		}
	}
}

func TestAgentRejoinsAfterGenerationLoss(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for _, cause := range []error{kerr.IllegalGeneration, kerr.RebalanceInProgress, kerr.UnknownMemberID, kerr.FencedMemberEpoch, kerr.StaleMemberEpoch, kerr.FencedInstanceID} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		a := agentReceiver{cluster: "demo", key: key, routes: http.HandlerFunc(agentTestRoute), stats: &agentDelivery{}, commit: func(context.Context, ...*kgo.Record) error { return fmt.Errorf("commit: %w", cause) }}
		err := a.consume(ctx, agentwire.Record(key, "demo", "agents", "/internal/alert-log", []byte("{}")))
		cancel()
		if !errors.Is(err, cause) || a.stats.commitErrors.Load() != 1 || a.stats.retries.Load() != 0 || a.stats.commits.Load() != 0 {
			t.Fatalf("expected generation error on first try, got %v", err)
		}
	}
}

func TestAgentHealth(t *testing.T) {
	c := &Consumer{}
	if ok, _, _ := c.AgentHealth(); ok {
		t.Fatal("unconfigured agent")
	}
	c.agent = &agentDelivery{}
	if ok, ready, _ := c.AgentHealth(); !ok || ready {
		t.Fatal("ready before first fetch")
	}
	p := &c.agent.progress
	p.running.Store(true)
	p.partitions.Store(1)
	p.OnBrokerRead(kgo.BrokerMetadata{}, 1, 0, 0, 0, nil)
	if _, ready, _ := c.AgentHealth(); !ready {
		t.Fatal("idle topic marked unhealthy")
	}
	now := time.Now()
	old := now.Add(-2 * runtimeStall).UnixNano()
	p.failedFetch.Store(old)
	p.failedCommit.Store(old)
	p.lastFetch.Store(old)
	p.recoverIdle(now)
	if p.failedFetch.Load() == 0 || p.failedCommit.Load() == 0 {
		t.Fatal("poll timeout is not proof of recovery")
	}
	p.OnBrokerRead(kgo.BrokerMetadata{}, 1, 0, 0, 0, nil)
	p.recoverIdle(now)
	if _, ready, _ := c.AgentHealth(); !ready {
		t.Fatal("healthy idle partition did not recover")
	}
	p.pending.Store(time.Now().Add(-2 * runtimeStall).UnixNano())
	if _, ready, _ := c.AgentHealth(); ready {
		t.Fatal("stalled delivery marked healthy")
	}
}

// Requires a disposable broker. Verify actual group offsets and both quarantine records.
func TestAgentConsumerQuarantineIntegration(t *testing.T) {
	broker := os.Getenv("AGENT_TEST_BROKER")
	if broker == "" {
		t.Skip("requires disposable Kafka")
	}
	ctx, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	cl, err := kgo.NewClient(kgo.SeedBrokers(broker))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	topic := fmt.Sprintf("agent-test-%d", time.Now().UnixNano())
	dlq := topic + "-quarantine"
	admin := kadm.NewClient(cl)
	for _, name := range []string{topic, dlq} {
		if _, err := admin.CreateTopic(ctx, 1, 1, nil, name); err != nil {
			t.Fatal(err)
		}
	}
	key := bytes.Repeat([]byte{1}, 32)
	unsigned := &kgo.Record{Topic: topic, Key: []byte("/internal/alert-log"), Value: []byte("not signed")}
	signed := agentwire.Record(key, "demo", topic, "/internal/alert-log", []byte(`{"alerts":[{"id":"one"},{"id":"bad"},{"id":"two"}]}`))
	if err := cl.ProduceSync(ctx, unsigned, signed).FirstErr(); err != nil {
		t.Fatal(err)
	}
	s := &agentDelivery{}
	client, err := newAgentConsumer([]string{broker}, topic, kgo.Dialer((&net.Dialer{}).DialContext), s)
	if err != nil {
		t.Fatal(err)
	}
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		consumeAgents(run, client, "demo", key, nil, http.HandlerFunc(agentTestRoute), s)
	}()
	defer func() { cancel(); <-done }()
	for s.commits.Load() < 2 {
		select {
		case <-ctx.Done():
			_, stats := s.health()
			t.Fatalf("no commit: %v", stats)
		case <-time.After(50 * time.Millisecond):
		}
	}
	offsets, err := admin.FetchOffsets(ctx, agentGroup)
	if err != nil || offsets[topic][0].At != 2 {
		t.Fatalf("group offsets: %v %v", offsets, err)
	}
	if ready, stats := s.health(); !ready || s.unauthenticated.Load() != 1 || s.quarantined.Load() != 2 || s.delivered.Load() != 2 {
		t.Fatalf("agent delivery: %v ready=%v", stats, ready)
	}
	cl.AddConsumePartitions(map[string]map[int32]kgo.Offset{dlq: {0: kgo.NewOffset().AtStart()}})
	var records []*kgo.Record
	for len(records) < 2 {
		batch := cl.PollRecords(ctx, 2)
		if err := batch.Err(); err != nil {
			t.Fatal(err)
		}
		records = append(records, batch.Records()...)
	}
	if agentHeader(records[0], "reason") != "unverified" || !bytes.Equal(records[0].Value, unsigned.Value) ||
		agentHeader(records[1], "reason") != "http_400" || agentHeader(records[1], "source_member") != "1.1" || string(records[1].Value) != `{"alerts":[{"id":"bad"}]}` {
		t.Fatal("unexpected quarantine records")
	}
}
