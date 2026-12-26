package store

import (
	"context"
	"encoding/json"
	"strconv"
)

type ForensicEntry struct {
	Path        string          `json:"path"`
	Op          string          `json:"op"`
	Size        int64           `json:"size"`
	Mtime       string          `json:"mtime"`
	SHA256      string          `json:"sha256,omitempty"`
	SnappedAt   string          `json:"snapped_at"`
	ContainerID string          `json:"container_id,omitempty"`
	Baseline    bool            `json:"baseline,omitempty"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
}

func (c *Scoped) InsertForensicEvents(ctx context.Context, ns, pod string, entries []ForensicEntry) error {
	if len(entries) == 0 {
		return nil
	}
	paths := make([]string, len(entries))
	ops := make([]string, len(entries))
	sizes := make([]int64, len(entries))
	mtimes := make([]string, len(entries))
	shas := make([]string, len(entries))
	snaps := make([]string, len(entries))
	containers := make([]string, len(entries))
	baselines := make([]bool, len(entries))
	metadata := make([]string, len(entries))
	for i, e := range entries {
		paths[i], ops[i], sizes[i] = e.Path, e.Op, e.Size
		mtimes[i], shas[i], snaps[i] = e.Mtime, e.SHA256, e.SnappedAt
		containers[i], baselines[i] = e.ContainerID, e.Baseline
		metadata[i] = string(e.Metadata)
		if metadata[i] == "" {
			metadata[i] = "null"
		}
	}
	_, err := c.s.pool.Exec(ctx,
		`INSERT INTO forensic_events (cluster_id, ns, pod, path, op, size, mtime, sha256, snapped_at, container_id, baseline, metadata, ts)
		 SELECT $1, $2, $3, u.path, u.op, u.size, u.mtime, u.sha, u.snap, u.container, u.baseline, u.metadata::jsonb, LEAST(u.snap::timestamptz, NOW())
		 FROM forensic_watches w
		 CROSS JOIN unnest($4::text[], $5::text[], $6::bigint[], $7::text[], $8::text[], $9::text[], $10::text[], $11::bool[], $12::text[]) AS u(path, op, size, mtime, sha, snap, container, baseline, metadata)
		 WHERE w.cluster_id=$1 AND w.key=$2 || '/' || $3 AND w.ns=$2 AND w.pod=$3
		   AND w.active AND w.source='manual' AND NOT u.baseline
		   AND u.snap::timestamptz >= w.started_at AND u.snap::timestamptz > NOW() - INTERVAL '24 hours'
		 ON CONFLICT (cluster_id, ns, pod, path, op, snapped_at) DO NOTHING`,
		c.id, ns, pod, paths, ops, sizes, mtimes, shas, snaps, containers, baselines, metadata)
	return err
}

const maxForensicEntries = 5000

func (c *Scoped) ForensicPage(ctx context.Context, ns, pod string, after int64, limit int) ([]ForensicEntry, string, error) {
	rows, err := c.s.pool.Query(ctx, `SELECT id,path,op,size,mtime,sha256,snapped_at,container_id,baseline,metadata FROM forensic_events WHERE cluster_id=$1 AND ns=$2 AND pod=$3 AND ($4::bigint=0 OR id<$4) AND ts>now()-interval '24 hours' ORDER BY id DESC LIMIT $5`, c.id, ns, pod, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	entries := make([]ForensicEntry, 0)
	var last int64
	for rows.Next() {
		var e ForensicEntry
		var id int64
		var sha *string
		if err := rows.Scan(&id, &e.Path, &e.Op, &e.Size, &e.Mtime, &sha, &e.SnappedAt, &e.ContainerID, &e.Baseline, &e.Metadata); err != nil {
			return nil, "", err
		}
		if sha != nil {
			e.SHA256 = *sha
		}
		if len(entries) == limit {
			return entries, strconv.FormatInt(last, 10), nil
		}
		last = id
		entries = append(entries, e)
	}
	return entries, "", rows.Err()
}

func (c *Scoped) QueryForensicEvents(ctx context.Context, ns, pod string) ([]ForensicEntry, error) {
	rows, err := c.s.pool.Query(ctx,
		`SELECT path, op, size, mtime, sha256, snapped_at, container_id, baseline, metadata FROM (
			SELECT path, op, size, mtime, sha256, snapped_at, container_id, baseline, metadata, ts, id
			FROM forensic_events
			WHERE cluster_id=$1 AND ns=$2 AND pod=$3 AND ts > NOW() - INTERVAL '24 hours'
			ORDER BY ts DESC, id DESC
			LIMIT $4
		 ) recent
		 ORDER BY ts, id`,
		c.id, ns, pod, maxForensicEntries)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := make([]ForensicEntry, 0)
	for rows.Next() {
		var e ForensicEntry
		var sha *string
		if err := rows.Scan(&e.Path, &e.Op, &e.Size, &e.Mtime, &sha, &e.SnappedAt, &e.ContainerID, &e.Baseline, &e.Metadata); err != nil {
			return nil, err
		}
		if sha != nil {
			e.SHA256 = *sha
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

func (c *Scoped) UpsertForensicWatch(ctx context.Context, ns, pod, source string) error {
	if source != "manual" {
		source = "anomaly"
	}
	_, err := c.s.pool.Exec(ctx, `
		INSERT INTO forensic_watches (cluster_id, key, ns, pod, started_at, active, source)
		VALUES ($1,$2,$3,$4,NOW(),TRUE,$5)
		ON CONFLICT (cluster_id, key) DO UPDATE SET active=TRUE, started_at=NOW(), source=$5
		WHERE NOT forensic_watches.active OR (forensic_watches.source <> 'manual' AND EXCLUDED.source='manual')`,
		c.id, ns+"/"+pod, ns, pod, source)
	return err
}

func (c *Scoped) DeleteForensicWatch(ctx context.Context, ns, pod string) error {
	_, err := c.s.pool.Exec(ctx,
		`DELETE FROM forensic_watches WHERE cluster_id=$1 AND key=$2`, c.id, ns+"/"+pod)
	return err
}

type ForensicWatch struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Source    string `json:"source"`
}

func (c *Scoped) ListActiveForensicWatches(ctx context.Context) ([]ForensicWatch, error) {
	rows, err := c.s.pool.Query(ctx, `
		SELECT ns, pod, source
		FROM forensic_watches
		WHERE cluster_id = $1 AND active = TRUE
		ORDER BY ns, pod`, c.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var watches []ForensicWatch
	for rows.Next() {
		var watch ForensicWatch
		if err := rows.Scan(&watch.Namespace, &watch.Pod, &watch.Source); err != nil {
			return nil, err
		}
		watches = append(watches, watch)
	}
	return watches, rows.Err()
}
