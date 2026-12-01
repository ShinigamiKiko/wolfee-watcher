package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/wolfee-watcher/tracee-bridge/internal/hub"
	"github.com/wolfee-watcher/tracee-bridge/internal/k8s"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTraceeAcknowledgement(t *testing.T) {
	s := &Server{ingestSlots: make(chan struct{}, 1), podCache: &k8s.PodCache{}}
	raw := `{"timestamp":1700000000000000001,"hostProcessId":23,"processName":"worker","eventName":"execve","podName":"worker","podNamespace":"default"}`
	request := func(node string) int {
		r := httptest.NewRequest("POST", "/tracee/event?node="+node, strings.NewReader(raw))
		w := httptest.NewRecorder()
		s.handleTracee(w, r)
		return w.Code
	}
	var ids []string
	var fail = true
	s.publish = func(ctx context.Context, batch []*mapper.UIEvent) error {
		if len(batch) != 1 {
			t.Fatalf("batch size %d", len(batch))
		}
		ids = append(ids, batch[0].EventID)
		if fail {
			return errors.New("broker unavailable")
		}
		return nil
	}
	if code := request("n1"); code != 503 {
		t.Fatalf("unacknowledged %d", code)
	}
	fail = false
	if request("n1") != 200 || request("n2") != 200 || len(ids) != 3 || ids[0] == "" || ids[0] != ids[1] || ids[1] == ids[2] {
		t.Fatalf("retry and node identity: %v", ids)
	}
	s.ingestSlots <- struct{}{}
	if code := request("n1"); code != 503 || len(ids) != 3 {
		t.Fatalf("full bridge returned %d", code)
	}
}

// Run first with a fresh disposable topic, then run TestForensicKafkaDeliveryAPI
// in kvisior with the same topic and a disposable migrated database.
func TestForensicKafkaDeliverySource(t *testing.T) {
	broker, topic := os.Getenv("FORENSIC_TEST_BROKER"), os.Getenv("FORENSIC_TEST_TOPIC")
	if broker == "" || topic == "" {
		t.Skip("requires disposable Kafka topic")
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := hub.New(ctx, []string{broker}, topic, "")
	defer func() { cancel(); h.Close(3 * time.Second) }()
	s := &Server{ingestSlots: make(chan struct{}, 2), podCache: &k8s.PodCache{}, publish: h.PublishBatch}
	stamp := time.Now().UTC().Truncate(5 * time.Minute)
	for batch := 0; batch < 100; batch++ {
		records := make([]map[string]any, 100)
		for j := range records {
			i := batch*100 + j
			sc := []string{"execve", "connect", "read", "read"}[i%4]
			records[j] = map[string]any{"timestamp": stamp.UnixNano() + int64(i), "eventName": sc, "podName": "probe", "podNamespace": topic, "podUID": "verify-uid", "containerId": "verify-container", "processName": "worker", "hostProcessId": i + 1}
		}
		body, err := json.Marshal(records)
		if err != nil {
			t.Fatal(err)
		}
		copies := 1
		if batch == 0 {
			copies = 2
		}
		for range copies {
			r := httptest.NewRequest("POST", "/tracee/event?node=test-node", bytes.NewReader(body))
			w := httptest.NewRecorder()
			s.handleTracee(w, r)
			if w.Code != 200 {
				t.Fatalf("batch=%d status=%d body=%s", batch, w.Code, w.Body.String())
			}
		}
	}
	if h.Passed() != 10100 {
		t.Fatal(h.Passed())
	}
	t.Log("Kafka acknowledged 10,000 distinct inputs and one replay of 100.")
}
