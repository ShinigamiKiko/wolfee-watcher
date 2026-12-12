package consumer

import (
	"testing"
	"time"
)

func TestMemfdIdentityAndEventTime(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	then := time.Now().UTC().Add(-48 * time.Hour)
	send := func(op string, pid any, uid, container string, at time.Time) []*AnomalyEvent {
		return c.evaluateRaw(t.Context(), event(map[string]any{
			"syscall": op, "namespace": "test", "pod": "orders-api-0", "pid": pid, "uid": 0,
			"podUID": uid, "containerId": container, "ts": at.Format(time.RFC3339Nano),
		}))
	}
	for _, pid := range []any{nil, 0, -1, "invalid", 1.3, "", 1 << 36} {
		send("memfd_create", pid, "p", "c", then)
		if got := send("execve", pid, "p", "c", then); len(got) != 0 {
			t.Fatalf("invalid PID %v matched", pid)
		}
	}
	send("memfd_create", 321, "p", "c", then)
	for _, tt := range []struct {
		pid            int
		uid, container string
		delta          time.Duration
	}{
		{322, "p", "c", time.Second}, {321, "q", "c", time.Second}, {321, "p", "other", time.Second},
		{321, "", "c", time.Second}, {321, "p", "", time.Second}, {321, "p", "c", -time.Second},
	} {
		if got := send("execve", tt.pid, tt.uid, tt.container, then.Add(tt.delta)); len(got) != 0 {
			t.Fatalf("false correlation: %+v", tt)
		}
	}
	at := then.Add(time.Second)
	got := send("execve", "321", "p", "c", at)
	if len(got) != 1 || got[0].Kind != KindFilelessExec || got[0].SrcPID != "321" || got[0].SrcUID != "0" || !got[0].Ts.Equal(at) {
		t.Fatalf("missed delayed event: %+v", got)
	}
	send("memfd_create", 321, "p", "c", then)
	if got := send("execve", 321, "p", "c", then.Add(filelessWindow+time.Second)); len(got) != 0 {
		t.Fatal("backlog collapsed the event interval")
	}
}

func TestSourceTimeFallsBackToKafkaTimestamp(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	stamp := time.Now().Add(-48 * time.Hour)
	for _, ts := range []string{"", "invalid", time.Time{}.Format(time.RFC3339), time.Now().Add(48 * time.Hour).Format(time.RFC3339)} {
		got := c.evaluateEventAt(t.Context(), map[string]any{"namespace": "test", "pod": "api", "syscall": "ptrace", "ts": ts}, stamp)
		if len(got) != 1 || !got[0].Ts.Equal(stamp) {
			t.Fatalf("timestamp fallback for %q: %+v", ts, got)
		}
	}
}
