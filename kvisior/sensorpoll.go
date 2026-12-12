package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/hub"
)

// A hub does not run the in-cluster collector. Read through each configured
// federation edge so the index and SSE subscribers share the latest snapshot.
func (f *federation) watchSensor(ctx context.Context, cluster string, publish hub.Publisher) {
	var etag string
	interval := time.NewTicker(30 * time.Second)
	defer interval.Stop()
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, 12*time.Second)
		ep, err := f.endpoint(attempt, cluster)
		if err == nil && ep.enabled {
			var next string
			next, err = f.fetchSensor(attempt, cluster, ep.url, etag, publish)
			if err == nil {
				etag = next
			}
		}
		cancel()
		if err != nil && ctx.Err() == nil {
			slog.Warn("edge_sensor_poll_failed", "cluster", cluster, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-interval.C:
		}
	}
}

func (f *federation) fetchSensor(ctx context.Context, cluster, endpoint, etag string, publish hub.Publisher) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || f.token == "" {
		return "", fmt.Errorf("edge unavailable")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/sensor/api/snapshot"
	u.RawQuery, u.RawPath, u.Fragment = "", "", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set(clusterctx.Header, cluster)
	req.Header.Set(federationTokenHeader, f.token)
	req.Header.Set(federatedUserHeader, "kvisior-snapshot-reader")
	req.Header.Set(federatedRoleHeader, "ro")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	// Use the federation transport directly so a redirect is never followed.
	resp, err := f.transport.RoundTrip(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && etag != "" {
		return etag, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("sensor returned HTTP %d", resp.StatusCode)
	}
	const limit = 64 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > limit || raw[0] != '{' || !json.Valid(raw) {
		return "", fmt.Errorf("invalid sensor snapshot")
	}
	next := resp.Header.Get("ETag")
	if next == "" || next != etag {
		publish.Publish(hub.Event{Cluster: cluster, Type: "sensor_snapshot", Data: raw})
		if etag == "" {
			slog.Info("edge_sensor_snapshot_ready", "cluster", cluster, "bytes", len(raw))
		}
	}
	return next, nil
}
