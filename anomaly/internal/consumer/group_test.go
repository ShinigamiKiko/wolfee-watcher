package consumer

import (
	"github.com/twmb/franz-go/pkg/kgo"
	"testing"
	"time"
)

func TestGroupIdentityAndReplay(t *testing.T) {
	c := new(Consumer)
	a := AnomalyEvent{Kind: KindUnexpectedListen, SrcPod: "p", DstIP: "192.0.2.1", DstPort: 40001, ID: "first"}
	r := kgo.Record{Topic: "events", Offset: 10, Timestamp: time.Unix(7200, 0)}
	if !c.liveOccurrence(&a, &r) || a.Occurrences != 1 {
		t.Fatal(a)
	}
	next := a
	next.DstPort++
	next.ID = "second"
	r.Offset++
	if !c.liveOccurrence(&next, &r) || next.Occurrences != 2 || next.ID != "first" {
		t.Fatal(next)
	}
	if c.liveOccurrence(&a, &r) {
		t.Fatal("counted replay")
	}
	for _, change := range []func(*AnomalyEvent){func(e *AnomalyEvent) { e.Parent = "other" }, func(e *AnomalyEvent) { e.contextSignature = "other" }, func(e *AnomalyEvent) { e.DstIP = "192.0.2.2" }, func(e *AnomalyEvent) { e.PodUID = "other" }, func(e *AnomalyEvent) { e.PolicyID = "other" }} {
		b := a
		change(&b)
		if b.groupID(&r) == a.groupID(&r) {
			t.Fatal("merged distinct evidence")
		}
	}
	key := a.groupID(&r)
	r.Timestamp = r.Timestamp.Add(time.Hour)
	if a.groupID(&r) != key {
		t.Fatal("broker time overrode call time")
	}
	a.Ts = a.Ts.Add(time.Hour)
	if a.groupID(&r) == key {
		t.Fatal("hour boundary")
	}
	if (&AnomalyEvent{Kind: KindFilelessExec}).groupable() {
		t.Fatal("grouped critical signal")
	}
}
