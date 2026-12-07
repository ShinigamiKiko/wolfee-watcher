package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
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
	hub     *hub.Hub
	anomaly bk
	sensor  bk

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
	if err := a.anomaly.get(ctx, fmt.Sprintf("/api/anomalies?since=%s&limit=50", a.anomalyCursor), &resp); err != nil {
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
	var snapshot json.RawMessage
	if err := a.sensor.get(ctx, "/api/snapshot", &snapshot); err != nil {
		log.Printf("[collector/sensor] fetch failed: %v", err)
		return
	}
	a.hub.Publish(hub.Event{Type: "sensor_snapshot", Data: snapshot})
	log.Printf("[collector/sensor] snapshot published: %d bytes, %s", len(snapshot), summarizeSnapshot(snapshot))
}

func summarizeSnapshot(raw json.RawMessage) string {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return "unparseable"
	}
	if len(top) == 0 {
		return "empty object"
	}
	var parts []string
	for _, k := range []string{"pods", "namespaces", "workloads", "nodes", "services", "edges"} {
		if v, ok := top[k]; ok {
			var arr []json.RawMessage
			if json.Unmarshal(v, &arr) == nil {
				parts = append(parts, fmt.Sprintf("%s=%d", k, len(arr)))
			}
		}
	}
	if len(parts) == 0 {
		keys := make([]string, 0, len(top))
		for k := range top {
			keys = append(keys, k)
		}
		return "keys=" + strings.Join(keys, ",")
	}
	return strings.Join(parts, " ")
}
