package consumer

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/anomaly-detector/internal/broadcast"
)

func TestSourceReceiptAcrossPartitions(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	at := time.Date(2026, 1, 1, 12, 10, 0, 0, time.UTC)
	a := AnomalyEvent{SourceID: "call-a", Ts: at, Kind: KindUnexpectedBinary, SrcPod: "worker", PodUID: "u", Detail: "job"}
	r := kgo.Record{Topic: "events", Partition: 1, Offset: 10, Timestamp: at.Add(time.Hour)}
	first := a
	if !c.liveOccurrence(&first, &r) {
		t.Fatal("first call skipped")
	}
	r.Partition = 2
	r.Offset = 99
	retry := a
	if c.liveOccurrence(&retry, &r) {
		t.Fatal("counted live retry on another partition")
	}
	next := a
	next.SourceID = "call-b"
	next.Ts = at.Add(-time.Minute)
	if !c.liveOccurrence(&next, &r) || next.Occurrences != 2 || !next.Ts.Equal(at.Add(-time.Minute)) || !next.LastSeen.Equal(at) {
		t.Fatal("late receipt", next)
	}
}

func TestDedupIdentity(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	at := time.Now().Add(-time.Hour)
	a := AnomalyEvent{Ts: at, Kind: KindUnauthorizedFlow, SrcPod: "worker", PodUID: "u", ContainerID: "c", DstIP: "192.0.2.1", DstPort: 443, Protocol: "TCP"}
	c.markEmitted(&a)
	if !c.isDuplicate(&a) {
		t.Fatal("same flow not recognized")
	}
	for _, edit := range []func(*AnomalyEvent){
		func(b *AnomalyEvent) { b.PodUID = "replaced" },
		func(b *AnomalyEvent) { b.ContainerID = "another" },
		func(b *AnomalyEvent) { b.DstPort = 8080 },
		func(b *AnomalyEvent) { b.Protocol = "UDP" },
		func(b *AnomalyEvent) { b.Ts = at.Add(6 * time.Minute) },
	} {
		b := a
		edit(&b)
		if c.isDuplicate(&b) {
			t.Fatal("merged distinct events", b)
		}
	}
}

func TestGroupedDeliverySourceReplay(t *testing.T) {
	ctx, pool := testDB(t)
	c := testConsumer()
	defer c.recon.Stop()
	c.pool = pool
	var got []AnomalyEvent
	c.bcast = broadcast.NewWithPublisher(func(kind string, data []byte) {
		var a AnomalyEvent
		if err := json.Unmarshal(data, &a); err != nil {
			t.Fatal(err)
		}
		got = append(got, a)
	})
	for _, stmt := range []string{
		`CREATE TEMP TABLE anomaly_events (LIKE public.anomaly_events INCLUDING ALL)`,
		`CREATE TEMP TABLE alerts (LIKE public.alerts INCLUDING ALL)`,
		`CREATE TEMP TABLE anomaly_group_receipts (LIKE public.anomaly_group_receipts INCLUDING ALL)`,
		`ALTER TABLE anomaly_group_receipts ADD FOREIGN KEY (cluster_id,group_id) REFERENCES anomaly_events(cluster_id,ext_id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 1, 1, 12, 10, 0, 0, time.UTC)
	a := AnomalyEvent{SourceID: "call-a", Ts: at, Kind: KindUnexpectedBinary, SrcPod: "worker", PodUID: "u", Detail: "job", PolicyID: "test"}
	r := kgo.Record{Topic: "events", Partition: 1, Offset: 10, Timestamp: at.Add(time.Hour)}
	save := func(want bool) {
		ok, err := c.emitGrouped(ctx, &a, &r)
		if err != nil || ok != want {
			t.Fatalf("saved=%v, expected=%v, err=%v", ok, want, err)
		}
	}
	save(true)
	save(false)
	r.Partition = 4
	r.Offset = 400
	save(false)
	a.SourceID = "call-b"
	a.Ts = at.Add(-time.Minute)
	save(true)
	if len(got) != 2 || got[0].ID != got[1].ID || got[1].Revision == got[0].Revision || got[1].Occurrences != 2 || !got[1].Ts.Equal(a.Ts) || !got[1].LastSeen.Equal(at) {
		t.Fatal("bad group", got)
	}
	var groups, receipts, alerts int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM anomaly_events),(SELECT count(*) FROM anomaly_group_receipts),(SELECT count(*) FROM alerts)`).Scan(&groups, &receipts, &alerts); err != nil || groups != 1 || receipts != 2 || alerts != 1 {
		t.Fatal(groups, receipts, alerts, err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM anomaly_events"); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM anomaly_group_receipts").Scan(&receipts); err != nil || receipts != 0 {
		t.Fatal("receipt leak", err)
	}
}

func TestLiveDetectionPolicyGate(t *testing.T) {
	ctx, pool := testDB(t)
	c := testConsumer()
	defer c.recon.Stop()
	c.pool = pool
	var got []AnomalyEvent
	c.bcast = broadcast.NewWithPublisher(func(kind string, data []byte) {
		var e AnomalyEvent
		if kind != "anomaly_event" || json.Unmarshal(data, &e) != nil {
			t.Fatal("unexpected emission", kind)
		}
		got = append(got, e)
	})
	for _, stmt := range []string{
		`CREATE TEMP TABLE anomaly_events (LIKE public.anomaly_events INCLUDING ALL)`,
		`CREATE TEMP TABLE alerts (LIKE public.alerts INCLUDING ALL)`,
		`CREATE TEMP TABLE anomaly_group_receipts (LIKE public.anomaly_group_receipts INCLUDING ALL)`,
		`CREATE TEMP TABLE runtime_policies AS SELECT 'fixture'::text id,FALSE enabled,'Syscall'::text det_type,
 '{"id":"fixture","syscall":"accept"}'::jsonb data, now()-interval '1 hour' active_from,now() updated_at`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	r := &kgo.Record{Topic: "events", Timestamp: time.Now()}
	send := func(id string) {
		r.Offset++
		r.Value = event(map[string]any{"namespace": "test", "pod": "worker", "syscall": "accept", "ts": r.Timestamp, "id": id})
		if err := c.persistRecord(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	assert := func(n int, emitted int) {
		var rows, receipts int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM anomaly_events),(SELECT count(*) FROM anomaly_group_receipts)`).Scan(&rows, &receipts); err != nil || rows != n || receipts != n || len(got) != emitted {
			t.Fatal(err, rows, receipts, len(got))
		}
	}
	send("event-one")
	send("event-one")
	assert(0, 1)
	if _, err := pool.Exec(ctx, "UPDATE runtime_policies SET enabled=true"); err != nil {
		t.Fatal(err)
	}
	send("event-two")
	send("event-two")
	assert(1, 2)
	if got[0].PolicyID != "" || got[1].PolicyID != "fixture" || got[1].Revision == "" {
		t.Fatal("policy gate", got)
	}
}
