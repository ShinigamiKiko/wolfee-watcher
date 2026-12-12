package recon

import (
	"testing"
	"time"
)

func TestScanLateHitsDoNotRewindWindow(t *testing.T) {
	d := New()
	defer d.Stop()
	end := time.Now().Add(-48 * time.Hour)
	observe := func(port uint32, ts time.Time) []Alert { return d.Observe("ns", "app", "192.0.2.1", port, ts) }
	for p := uint32(1001); p < 1005; p++ {
		for range 4 {
			observe(p, end)
		}
	}
	d.cleanup(time.Now())
	if _, hits := d.Stats(); hits != 4 {
		t.Fatalf("expected four distinct ports, got %d", hits)
	}
	if got := observe(1005, end.Add(-2*ScanWindow)); len(got) != 0 {
		t.Fatal("late record included future ports")
	}
	got := observe(1005, end.Add(-time.Second))
	if len(got) != 1 || got[0].Kind != KindPortScan || !got[0].WindowEnd.Equal(end) || got[0].Count != 5 {
		t.Fatalf("late scan: %+v", got)
	}
	if got := observe(1006, end.Add(-time.Second)); len(got) != 0 {
		t.Fatal("duplicate scan")
	}
	d.cleanup(time.Now().Add(3 * ScanWindow))
	if n, _ := d.Stats(); n != 0 {
		t.Fatal("unused window was retained")
	}
}
