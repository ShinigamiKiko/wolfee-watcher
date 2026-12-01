package alerter

import (
	"errors"
	"testing"
	"time"

	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
	"github.com/wolfee-watcher/tracee-bridge/internal/matcher"
)

func TestNodesAndFailedSpool(t *testing.T) {
	var got []alertspkg.AlertLog
	fail := true
	a := &Alerter{
		rules: []matcher.Rule{{ID: "rule", Syscall: "connect", Enabled: true}},
		dedup: make(map[string]time.Time),
		send: func(alert alertspkg.AlertLog) error {
			if fail { return errors.New("spool failed") }
			got = append(got, alert)
			return nil
		},
	}
	ev := &mapper.UIEvent{Node: "node-a", Syscall: "connect"}
	if err := a.Evaluate(ev); err == nil { t.Fatal("must report spool error") }
	fail = false
	if err := a.Evaluate(ev); err != nil { t.Fatal(err) }
	if err := a.Evaluate(ev); err != nil { t.Fatal(err) }
	second := *ev
	second.Node = "node-b"
	if err := a.Evaluate(&second); err != nil { t.Fatal(err) }
	if len(got) != 2 || got[0].Fingerprint == got[1].Fingerprint || got[0].DeliveryID == got[1].DeliveryID {
		t.Fatalf("expected separate node alerts, got %d", len(got))
	}
}
