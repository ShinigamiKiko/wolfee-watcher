package alerter

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/sensor/internal/collector"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
)

type emptySnapshot struct{}

func (emptySnapshot) GetSnapshot() *collector.Snapshot { return nil }

func startTestAlerter(t *testing.T) *Alerter {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	a, err := New(ctx, emptySnapshot{})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); a.Close() })
	return a
}

func TestDeploymentDeliverySurvivesRestart(t *testing.T) {
	received := make(chan alertspkg.AlertLog, 16)
	var online atomic.Bool
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/pull/alert-rules" {
			w.Write([]byte(`{"policies":[]}`))
			return
		}
		var payload struct{ Alerts []alertspkg.AlertLog }
		if r.URL.Path != "/internal/alert-log" || json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload.Alerts) != 1 {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(400)
			return
		}
		received <- payload.Alerts[0]
		if !online.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer edge.Close()
	t.Setenv("KVISIOR_URL", edge.URL)
	t.Setenv("DELIVERY_SPOOL_DIR", t.TempDir())
	t.Setenv("SENSOR_ROLE", "auto")
	t.Setenv("SENSOR_ALERT_SPOOL_MAX_BYTES", "4096")
	receive := func() alertspkg.AlertLog {
		t.Helper()
		select {
		case alert := <-received:
			return alert
		case <-time.After(5 * time.Second):
			t.Fatal("no alert received")
			return alertspkg.AlertLog{}
		}
	}
	a := startTestAlerter(t)
	r := deployRule{ID: "test"}
	start := time.Now().UTC()
	a.emit(r, "team", "web", "check", "detail")
	first := receive()
	if id, err := hex.DecodeString(first.DeliveryID); err != nil || len(id) != 32 || first.Timestamp.Before(start) || first.Timestamp.After(time.Now()) {
		t.Fatalf("invalid metadata %+v", first)
	}
	a.emit(r, "team", "web", "check", "same")
	if s := a.AlertSpoolStatus(); s.Pending != 1 || s.Rejected != 0 || !s.Durable || s.Capacity != 4096 {
		t.Fatalf("deduplication or persistence failed: %+v", s)
	}
	// A full spool must not suppress a later retry of the second workload.
	a.emit(r, "team", "other", "check", "first")
	a.emit(r, "team", "other", "check", "retry")
	if s := a.AlertSpoolStatus(); s.Rejected != 2 || a.alertsLost.Load() != 2 {
		t.Fatalf("failed admissions were suppressed: %+v", s)
	}
	a.Close()
	online.Store(true)
	b := startTestAlerter(t)
	replayed := receive()
	if first.DeliveryID != replayed.DeliveryID || !first.Timestamp.Equal(replayed.Timestamp) || first.Fingerprint != replayed.Fingerprint {
		t.Fatalf("unstable replay: %+v / %+v", first, replayed)
	}
	stop := time.Now().Add(5 * time.Second)
	for b.AlertSpoolStatus().Pending > 0 && time.Now().Before(stop) {
		time.Sleep(time.Millisecond)
	}
	if s := b.AlertSpoolStatus(); s.Pending != 0 || s.DeadFiles != 0 {
		t.Fatalf("queue did not drain: %+v", s)
	}
}

func TestInvalidSpoolIsNotSilentlyDowngraded(t *testing.T) {
	t.Setenv("KVISIOR_URL", "http://localhost")
	dir := t.TempDir()
	t.Setenv("DELIVERY_SPOOL_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "sensor-alerts"), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if a, err := New(context.Background(), emptySnapshot{}); err == nil {
		a.Close()
		t.Fatal("invalid spool unexpectedly accepted")
	}
}

func TestNetworkPolicyListFailureIsNotAnEmptyResult(t *testing.T) {
	var calls atomic.Int32
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer edge.Close()
	t.Setenv("KVISIOR_URL", edge.URL)
	a := &Alerter{fwd: alertspkg.NewForwarder(), dedup: make(map[string]time.Time)}
	defer a.Close()
	rule := deployRule{ID: "test", DeployChecks: []string{"ns-no-netpol-rt"}}
	snapshot := &collector.Snapshot{Namespaces: make([]corev1.Namespace, 1)}
	snapshot.Namespaces[0].Name = "team"
	evalClusterChecks(a, rule, snapshot, "")
	if len(a.dedup) != 0 {
		t.Fatal("incomplete snapshot produced a false alert")
	}
	snapshot.NetworkPolicies = []netv1.NetworkPolicy{}
	evalClusterChecks(a, rule, snapshot, "")
	a.Close()
	if calls.Load() != 1 {
		t.Fatalf("complete empty list yielded %d alerts", calls.Load())
	}
}
