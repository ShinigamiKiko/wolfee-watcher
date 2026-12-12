package kafka

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type testDetector struct{}

func (testDetector) ServeHTTP(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }
func (testDetector) DeliveryHealth() (bool, map[string]any)           { return true, nil }

func TestDetectorStartupRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	d := new(detectorEndpoint)
	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	d.ServeHTTP(w, req)
	if w.Code != 503 {
		t.Fatal("must not serve data before startup")
	}
	if ok, _ := d.DeliveryHealth(); ok {
		t.Fatal("ready too soon")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var first context.Context
		d.run(ctx, "demo", time.Millisecond, func(attempt context.Context) (http.Handler, error) {
			if first == nil {
				first = attempt
				return nil, errors.New("database warming up")
			}
			if first.Err() == nil {
				t.Error("previous worker still active")
			}
			return testDetector{}, nil
		})
	}()
	for {
		if ok, _ := d.DeliveryHealth(); ok {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("detector did not recover")
		case <-time.After(time.Millisecond):
		}
	}
	w = httptest.NewRecorder()
	d.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatal("routing did not recover")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("did not stop")
	}
}
