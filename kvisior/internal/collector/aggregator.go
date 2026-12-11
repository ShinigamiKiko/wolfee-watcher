package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

type bk struct {
	client *http.Client
	base   string
}

func (b bk) get(ctx context.Context, path string, out any) error {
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

func (b bk) post(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.base+path, nil)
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
	return nil
}

type Aggregator struct {
	sensorETag string
	hub        *hub.Hub
	anomaly    bk
	sensor     bk
	store      *store.Store

	anomalyCursor  string
	anomalyErrN    int
	pendingWatches map[string]*pendingWatch
	pods           podPhases
}

func New(
	h *hub.Hub,
	anomalyCl, sensorCl *http.Client,
	anomalyBase, sensorBase string,
	st *store.Store,
) *Aggregator {
	return &Aggregator{
		hub:            h,
		anomaly:        bk{anomalyCl, anomalyBase},
		sensor:         bk{sensorCl, sensorBase},
		store:          st,
		pendingWatches: make(map[string]*pendingWatch),
	}
}

// The history poll recovers committed records. Live-only detections have no
// database cursor and are delivered by the detector's authenticated stream.
func (a *Aggregator) streamAnomalies(ctx context.Context) {
	for ctx.Err() == nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.anomaly.base+"/api/events/stream", nil)
		if err != nil {
			return
		}
		client := *a.anomaly.client
		client.Timeout = 0
		resp, err := client.Do(req)
		if err == nil {
			if resp.StatusCode == http.StatusOK {
				sc := bufio.NewScanner(resp.Body)
				sc.Buffer(make([]byte, 16<<10), 1<<20)
				for sc.Scan() {
					raw, ok := bytes.CutPrefix(sc.Bytes(), []byte("data: "))
					if !ok {
						continue
					}
					var ev struct {
						ID          string `json:"id"`
						Occurrences int64  `json:"occurrences"`
					}
					if json.Unmarshal(raw, &ev) != nil || ev.ID == "" || (!strings.Contains(ev.ID, ":") && ev.Occurrences < 2) {
						continue
					}
					a.hub.Publish(hub.Event{Cluster: clusterctx.Local(), Type: "anomaly_event", Data: append(json.RawMessage(nil), raw...)})
				}
			}
			resp.Body.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}
func (a *Aggregator) Run(ctx context.Context) {
	go a.streamAnomalies(ctx)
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
		slog.Warn("poll_failed", "component", "kvisior/collector", "source", tag, "error", err, "consecutive", *n)
	}
}

func (a *Aggregator) pollAnomaly(ctx context.Context) {
	defer a.processWatches(ctx, time.Now())

	var resp struct {
		Events []json.RawMessage `json:"events"`
	}
	path := "/api/anomalies?since=0&limit=500"
	if a.anomalyCursor != "" {
		path = fmt.Sprintf("/api/anomalies?since=%s&limit=500", a.anomalyCursor)
	}
	if err := a.anomaly.get(ctx, path, &resp); err != nil {
		logPollErr("anomaly", &a.anomalyErrN, err)
		return
	}
	a.anomalyErrN = 0
	for _, raw := range resp.Events {
		var ev struct {
			ID           string `json:"id"`
			Kind         string `json:"kind"`
			SrcNamespace string `json:"src_namespace"`
			SrcPod       string `json:"src_pod"`
		}
		decoded := json.Unmarshal(raw, &ev) == nil
		if decoded && validWatchTarget(ev.Kind, ev.SrcNamespace, ev.SrcPod) {
			a.queueWatch(ev.SrcNamespace, ev.SrcPod)
		}
		a.hub.Publish(hub.Event{Cluster: clusterctx.Local(), Type: "anomaly_event", Data: raw})
		if decoded && ev.ID != "" {
			a.anomalyCursor = ev.ID
		}
	}
}

func validWatchTarget(kind, ns, pod string) bool {
	return kind != "digest_change" && ns != "" && ns != "—" && pod != "" && !strings.Contains(pod, "/")
}

func (a *Aggregator) startForensicWatch(ctx context.Context, ns, pod string) error {
	watchCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	path := "/api/forensic/watch/" + url.PathEscape(ns) + "/" + url.PathEscape(pod) + "?source=anomaly"
	return a.sensor.post(watchCtx, path)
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
		a.pods.gen++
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
	if err := a.pods.update(snapshot); err != nil {
		slog.Warn("sensor_snapshot_unreadable", "component", "kvisior/collector/sensor", "error", err)
	}
	a.hub.Publish(hub.Event{Cluster: clusterctx.Local(), Type: "sensor_snapshot", Data: snapshot})
}
