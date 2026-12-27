package consumer

import (
	"github.com/twmb/franz-go/pkg/kgo"
	"testing"
	"time"
)

func TestReadAttemptGrouping(t *testing.T) {
	c := new(Consumer)
	r := kgo.Record{Topic: "events", Timestamp: time.Unix(7200, 0)}
	for _, kind := range []AnomalyKind{KindSensitiveOpen, KindContainerRecon} {
		for i, detail := range []string{"a (opened)", "a (denied)", "b (opened)", "a (opened)"} {
			r.Offset++
			a := AnomalyEvent{Kind: kind, SrcPod: "p", Detail: detail}
			want := int64(1)
			if i == 3 {
				want = 2
			}
			if !c.liveOccurrence(&a, &r) || a.Occurrences != want || c.liveOccurrence(&a, &r) {
				t.Fatalf("read groups: %+v, want %d", a, want)
			}
		}
	}
}

func TestVFSReadLiveGroups(t *testing.T) {
	c := new(Consumer)
	r := kgo.Record{Topic: "events", Timestamp: time.Unix(7200, 0)}
	for i, tc := range []struct {
		op                 string
		ret                int
		occurrences, bytes int64
	}{
		{"vfs_read", 4, 1, 4}, {"vfs_read", 9, 2, 13}, {"vfs_read", 0, 1, 0},
		{"vfs_read", -13, 1, 0}, {"vfs_readv", 3, 1, 3}, {"vfs_read", 1, 3, 14},
	} {
		r.Offset = int64(i)
		ev := map[string]any{"args": map[string]any{"pathname": "/tmp/.netrc", "returnValue": tc.ret}}
		a := evalFileRead(ev, &AnomalyEvent{Syscall: tc.op})[0]
		if !a.groupable() || !c.liveOccurrence(a, &r) || a.Occurrences != tc.occurrences || a.ReadBytes != tc.bytes || c.liveOccurrence(a, &r) {
			t.Fatalf("read group %d: %+v", i, a)
		}
	}
}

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
