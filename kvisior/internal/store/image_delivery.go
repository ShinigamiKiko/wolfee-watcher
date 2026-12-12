package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type imageScanWorkload struct {
	Image      string    `json:"image"`
	Pod        string    `json:"pod"`
	Namespace  string    `json:"namespace"`
	PodUID     string    `json:"podUID"`
	PodIP      string    `json:"podIP"`
	Node       string    `json:"node"`
	ObservedAt time.Time `json:"observedAt"`
}

type ImageScan struct {
	Image           string              `json:"image"`
	ScannedAt       time.Time           `json:"scannedAt"`
	DigestChanged   bool                `json:"digestChanged"`
	DigestChangedAt time.Time           `json:"digestChangedAt"`
	DurationMS      int64               `json:"durationMs"`
	Workloads       []imageScanWorkload `json:"workloads"`
	raw             json.RawMessage
}

// Decode the complete scan before acquiring a writer or changing the report.
// Keep the original JSON for fields owned by the scanner.
func DecodeImageScan(raw json.RawMessage) (*ImageScan, error) {
	var scan ImageScan
	if err := json.Unmarshal(raw, &scan); err != nil {
		return nil, err
	}
	if strings.TrimSpace(scan.Image) == "" {
		return nil, errors.New("image required")
	}
	for i, w := range scan.Workloads {
		if strings.TrimSpace(w.Pod) == "" && strings.TrimSpace(w.PodUID) == "" {
			return nil, fmt.Errorf("missing workload pod at index %d", i)
		}
	}
	scan.raw = raw
	return &scan, nil
}

// SendBatch executes all statements in a single implicit transaction. An
// invalid workload must roll back the scan and all prior workload inserts.
func (c *Scoped) SaveImageScan(ctx context.Context, scan *ImageScan) error {
	scannedAt := scan.ScannedAt
	if scannedAt.IsZero() {
		scannedAt = time.Now().UTC()
	}
	var batch pgx.Batch
	// With an empty in-memory cache the digest watcher sends a notification
	// with status=done and both timestamps set to the observation time. No
	// scan ran. Preserve the last report and the digest it actually covered.
	if scan.DigestChanged && scan.DurationMS == 0 && !scan.DigestChangedAt.IsZero() && scan.DigestChangedAt.Equal(scannedAt) {
		batch.Queue(`INSERT INTO image_scans(cluster_id,image,scanned_at,data,updated_at)
		 VALUES ($1,$2,$3, $4::jsonb || '{"status":"pending","digestOnly":true}'::jsonb, NOW())
		 ON CONFLICT (cluster_id,image) DO UPDATE SET
		   data = image_scans.data || jsonb_build_object(
		     'scannedDigest', COALESCE(image_scans.data->>'scannedDigest',image_scans.data->>'digest',''),
		     'digest',EXCLUDED.data->'digest', 'previousDigest',EXCLUDED.data->'previousDigest',
		     'digestChanged',true, 'digestChangedAt',EXCLUDED.data->'digestChangedAt'),
		   updated_at=NOW()
		 WHERE EXCLUDED.scanned_at > image_scans.scanned_at
		   AND EXCLUDED.scanned_at > CASE
		     WHEN pg_input_is_valid(image_scans.data->>'digestChangedAt','timestamptz')
		     THEN (image_scans.data->>'digestChangedAt')::timestamptz
		     ELSE image_scans.scanned_at END`, c.id, scan.Image, scannedAt, scan.raw)
	} else {
		batch.Queue(`INSERT INTO image_scans(cluster_id, image, scanned_at, data, updated_at)
		 VALUES ($1, $2, $3, $4, NOW())
		 ON CONFLICT (cluster_id, image) DO UPDATE SET
		    scanned_at = EXCLUDED.scanned_at,
		    data       = EXCLUDED.data,
		    updated_at = NOW()
		 WHERE (EXCLUDED.scanned_at >= image_scans.scanned_at
		        OR (image_scans.data->>'status' = 'error' AND EXCLUDED.data->>'status' = 'done'))
		   AND (COALESCE(image_scans.data->>'status','done') <> 'done'
		        OR COALESCE(EXCLUDED.data->>'status','done') = 'done')
		   AND (EXCLUDED.scanned_at <> image_scans.scanned_at OR image_scans.data->>'digestChanged' IS DISTINCT FROM 'true'
		        OR EXCLUDED.data->>'digestChanged' = 'true')
		   AND (EXCLUDED.scanned_at, EXCLUDED.data) IS DISTINCT FROM (image_scans.scanned_at, image_scans.data)`, c.id, scan.Image, scannedAt, scan.raw)
	}
	for _, workload := range scan.Workloads {
		observedAt := workload.ObservedAt
		if observedAt.IsZero() {
			observedAt = scannedAt
		}
		image := workload.Image
		if image == "" {
			image = scan.Image
		}
		data, err := json.Marshal(workload)
		if err != nil {
			return fmt.Errorf("encode image workload: %w", err)
		}
		batch.Queue(`
			INSERT INTO image_scan_workloads
			  (cluster_id, image, namespace, pod, pod_uid, pod_ip, node, observed_at, data)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (cluster_id, image, namespace, pod_uid, observed_at) DO UPDATE SET
			  pod = EXCLUDED.pod, pod_ip = EXCLUDED.pod_ip,
			  node = EXCLUDED.node, data = EXCLUDED.data`, c.id, image, workload.Namespace, workload.Pod, workload.PodUID, workload.PodIP, workload.Node, observedAt, data)
	}
	return c.s.pool.SendBatch(ctx, &batch).Close()
}

type ImageHistory struct {
	image string
	raw   json.RawMessage
}

func DecodeImageHistories(raw []byte) ([]ImageHistory, error) {
	var body struct {
		Histories []json.RawMessage `json:"histories"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	if body.Histories == nil {
		return nil, errors.New("histories array required")
	}
	items := make([]ImageHistory, len(body.Histories))
	for i, item := range body.Histories {
		var meta struct {
			Image string `json:"image"`
		}
		if json.Unmarshal(item, &meta) != nil || strings.TrimSpace(meta.Image) == "" {
			return nil, fmt.Errorf("invalid history at index %d", i)
		}
		items[i] = ImageHistory{image: meta.Image, raw: item}
	}
	return items, nil
}

func (c *Scoped) SaveImageHistories(ctx context.Context, histories []ImageHistory) error {
	if len(histories) == 0 {
		return nil
	}
	var batch pgx.Batch
	for _, item := range histories {
		batch.Queue(`INSERT INTO image_histories(cluster_id, image, data, updated_at)
		 VALUES ($1, $2, $3, NOW())
		 ON CONFLICT (cluster_id, image) DO UPDATE SET data = EXCLUDED.data, updated_at = NOW()
		 WHERE image_histories.data IS DISTINCT FROM EXCLUDED.data`, c.id, item.image, item.raw)
	}
	return c.s.pool.SendBatch(ctx, &batch).Close()
}
