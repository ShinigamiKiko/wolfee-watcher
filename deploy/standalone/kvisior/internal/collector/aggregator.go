package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/hub"
)

type bk struct {
	client *http.Client
	base   string
}

func (b bk) get(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.base+path, nil)
	if err != nil {
		return err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

type Aggregator struct {
	sensorETag string
	hub        *hub.Hub
	anomaly    bk
	sensor     bk

	anomalyCursor string
	anomalyErrN   int
}

func New(
	h *hub.Hub,
	anomalyCl, sensorCl *http.Client,
	anomalyBase, sensorBase string,
) *Aggregator {
	return &Aggregator{
		hub:     h,
		anomaly: bk{anomalyCl, anomalyBase},
		sensor:  bk{sensorCl, sensorBase},
	}
}

func (a *Aggregator) Run(ctx context.Context) {
	a.pollAnomaly(ctx)
	a.pollSensor(ctx)

	pollTick := time.NewTicker(5 * time.Second)
	sensorTick := time.NewTicker(60 * time.Second)
	defer pollTick.Stop()
	defer sensorTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pollTick.C:
			a.pollAnomaly(ctx)
		case <-sensorTick.C:
			a.pollSensor(ctx)
		}
	}
}

func logPollErr(tag string, n *int, err error) {
	*n++
	if *n == 1 || *n%10 == 0 {
		log.Printf("[collector/%s] %v (consecutive errors: %d)", tag, err, *n)
	}
}

func (a *Aggregator) pollAnomaly(ctx context.Context) {
	var resp struct {
		Events []json.RawMessage `json:"events"`
	}
	path := "/api/anomalies?latest=200"
	if a.anomalyCursor != "" {
		path = fmt.Sprintf("/api/anomalies?since=%s&limit=50", a.anomalyCursor)
	}
	if err := a.anomaly.get(ctx, path, &resp); err != nil {
		logPollErr("anomaly", &a.anomalyErrN, err)
		return
	}
	a.anomalyErrN = 0
	for _, raw := range resp.Events {
		if err := a.hub.Publish(hub.Event{Type: "anomaly_event", Data: raw}); err != nil {
			log.Printf("[collector/anomaly] journal failed, cursor retained: %v", err)
			return
		}
		var ev struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &ev) == nil && ev.ID != "" {
			a.anomalyCursor = ev.ID
		}
	}
}

func (a *Aggregator) pollSensor(ctx context.Context) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.sensor.base+"/api/snapshot", nil)
	if err != nil {
		return
	}
	if a.sensorETag != "" {
		req.Header.Set("If-None-Match", a.sensorETag)
	}
	resp, err := a.sensor.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return
	}
	if resp.StatusCode != http.StatusOK {
		return
	}
	var snapshot json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&snapshot); err != nil {
		return
	}
	a.sensorETag = resp.Header.Get("ETag")
	a.hub.Publish(hub.Event{Type: "sensor_snapshot", Data: snapshot})
}
