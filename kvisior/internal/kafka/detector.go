package kafka

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// A failed detector start must release its baseline persistence loop. Never
// pass a startup deadline as the lifetime of a successfully running detector.
type detectorEndpoint struct {
	mu      sync.RWMutex
	current http.Handler
}

func (d *detectorEndpoint) handler() http.Handler {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.current
}

func (d *detectorEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := d.handler()
	if h == nil {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "anomaly detector starting", http.StatusServiceUnavailable)
		return
	}
	h.ServeHTTP(w, r)
}
func (d *detectorEndpoint) DeliveryHealth() (bool, map[string]any) {
	if h, ok := d.handler().(interface{ DeliveryHealth() (bool, map[string]any) }); ok {
		return h.DeliveryHealth()
	}
	return false, map[string]any{"running": false}
}

func (d *detectorEndpoint) run(ctx context.Context, cluster string, delay time.Duration, start func(context.Context) (http.Handler, error)) {
	for ctx.Err() == nil {
		lifetime, cancel := context.WithCancel(ctx)
		timer := time.AfterFunc(30*time.Second, cancel)
		h, err := start(lifetime)
		if timer.Stop() && err == nil && h != nil && ctx.Err() == nil {
			d.mu.Lock()
			d.current = h
			d.mu.Unlock()
			<-ctx.Done()
			cancel()
			return
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = context.DeadlineExceeded
		}
		slog.Warn("anomaly_start_retry", "cluster", cluster, "error", err, "next", delay.String())
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(30*time.Second, 2*delay)
	}
}
