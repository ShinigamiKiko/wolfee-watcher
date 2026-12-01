package hub

import (
	"context"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
	"testing"
	"time"
)

func TestKafkaDeliveryTimeout_OutlastsBrokerFailover(t *testing.T) {
	t.Setenv("HUB_KAFKA_DELIVERY_TIMEOUT_SEC", "")
	if got := kafkaDeliveryTimeout(); got < time.Minute {
		t.Fatalf("default delivery timeout %s drops records during a broker restart", got)
	}
	t.Setenv("HUB_KAFKA_DELIVERY_TIMEOUT_SEC", "30")
	if got := kafkaDeliveryTimeout(); got != 30*time.Second {
		t.Fatalf("delivery timeout from env = %s, want 30s", got)
	}
}

func TestUnavailableBrokerNeverAcknowledgesBatch(t *testing.T) {
	producer, err := newProducer([]string{"127.0.0.1:1"}, "tracee-events", time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	h := &Hub{producer: producer}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := h.PublishBatch(ctx, []*mapper.UIEvent{{Syscall: "read"}, {Syscall: "execve"}}); err == nil || h.Passed() != 0 {
		t.Fatalf("unacknowledged batch: err=%v passed=%d", err, h.Passed())
	}
}
