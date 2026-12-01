package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

type BinaryExecQuery struct {
	Namespace string
	Pod       string
	PodUID    string
	Limit     int
}

// QuerySelectedRuntimeEvents returns only events selected when consumed from Kafka.
func (c *Scoped) QuerySelectedRuntimeEvents(ctx context.Context, limit int) ([]json.RawMessage, error) {
	if limit <= 0 || limit > 10000 { limit = 10000 }
	return c.listJSONBlobs(ctx, `SELECT data FROM binary_exec_events WHERE cluster_id=$1 AND ts > NOW() - INTERVAL '24 hours' ORDER BY ts DESC, id DESC LIMIT $2`, c.id, limit)
}

func (c *Scoped) InsertBinaryExecEvent(ctx context.Context, raw json.RawMessage) error {
	var ev map[string]json.RawMessage
	if err := json.Unmarshal(raw, &ev); err != nil {
		return fmt.Errorf("binary event JSON: %w", err)
	}
	get := func(names ...string) string {
		for _, name := range names {
			var value string
			if data, ok := ev[name]; ok && json.Unmarshal(data, &value) == nil && value != "" {
				return value
			}
		}
		return ""
	}
	parseTime := func(data json.RawMessage) time.Time {
		var text string
		if json.Unmarshal(data, &text) == nil {
			if ts, err := time.Parse(time.RFC3339Nano, text); err == nil {
				return ts
			}
			if ts, err := time.Parse(time.RFC3339, text); err == nil {
				return ts
			}
		}
		var seconds float64
		if json.Unmarshal(data, &seconds) == nil && seconds > 0 {
			return time.Unix(int64(seconds), 0)
		}
		return time.Now()
	}

	ns := get("namespace", "ns")
	pod := get("pod")
	ts := time.Now()
	if data, ok := ev["ts"]; ok {
		ts = parseTime(data)
	} else if data, ok := ev["timestamp"]; ok {
		ts = parseTime(data)
	}
	hash := sha256.Sum256(raw)
	eventID := get("id", "event_id", "eventId")
	_, err := c.s.pool.Exec(ctx, `
		INSERT INTO binary_exec_events
		  (cluster_id, event_id, event_hash, ts, ns, pod, pod_uid, pod_ip, container, node, "binary", process, cmdline, data)
		VALUES ($1,NULLIF($2, ''),$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (cluster_id, event_hash) DO NOTHING`,
		c.id, eventID, hex.EncodeToString(hash[:]), ts, ns, pod,
		get("pod_uid", "podUID", "uid"), get("pod_ip", "podIP"),
		get("container", "containerId"), get("node"), get("execpath", "binary"),
		get("process"), get("cmdline"), raw)
	return err
}

func (c *Scoped) QueryBinaryExecEvents(ctx context.Context, q BinaryExecQuery) ([]json.RawMessage, error) {
	if q.Limit <= 0 || q.Limit > 10000 {
		q.Limit = 10000
	}
	query := `SELECT data FROM binary_exec_events WHERE cluster_id = $1 AND syscall IN ('execve', 'execveat') AND ts > NOW() - INTERVAL '24 hours'`
	args := make([]any, 0, 5)
	args = append(args, c.id)
	if q.Namespace != "" {
		args = append(args, q.Namespace)
		query += fmt.Sprintf(" AND ns = $%d", len(args))
	}
	if q.Pod != "" {
		args = append(args, q.Pod)
		query += fmt.Sprintf(" AND pod = $%d", len(args))
	}
	if q.PodUID != "" {
		args = append(args, q.PodUID)
		query += fmt.Sprintf(" AND pod_uid = $%d", len(args))
	}
	args = append(args, q.Limit)
	query += fmt.Sprintf(" ORDER BY ts DESC, id DESC LIMIT $%d", len(args))
	return c.listJSONBlobs(ctx, query, args...)
}

type BinaryEventSummary struct {
	Namespace   string    `json:"namespace"`
	Pod         string    `json:"pod"`
	PodUID      string    `json:"pod_uid,omitempty"`
	PodIP       string    `json:"pod_ip,omitempty"`
	ContainerID string    `json:"container_id,omitempty"`
	Syscall     string    `json:"syscall"`
	Binary      string    `json:"binary"`
	Count       int       `json:"count"`
	LastTS      time.Time `json:"last_ts"`
}

const cursorOverlap = 128

type ForensicEventQuery struct {
	Namespace   string
	Pod         string
	PodUID      string
	ContainerID string
	Syscalls    []string
	SinceID     int64
	BeforeID    int64
	Limit       int
}

func withRowID(data json.RawMessage, id int64) json.RawMessage {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return data
	}
	out := make([]byte, 0, len(trimmed)+24)
	out = append(out, '{')
	out = append(out, fmt.Sprintf(`"_rid":%d`, id)...)
	if len(trimmed) > 1 && trimmed[1] != '}' {
		out = append(out, ',')
	}
	return append(out, trimmed[1:]...)
}

type ForensicEventPage struct {
	Events      []json.RawMessage
	NextID      int64
	HasMore     bool
	HasOlder    bool
	OlderCursor int64
}

const (
	initialPageLimit    = 5000
	incrementalPageSize = 500
	maxPageLimit        = 5000
)

func (c *Scoped) QueryFilteredBinaryEvents(ctx context.Context, q ForensicEventQuery) (ForensicEventPage, error) {
	initial := q.SinceID == 0 && q.BeforeID <= 0
	older := q.BeforeID > 0
	if q.Limit <= 0 {
		if initial || older {
			q.Limit = initialPageLimit
		} else {
			q.Limit = incrementalPageSize
		}
	}
	if q.Limit > maxPageLimit {
		q.Limit = maxPageLimit
	}
	if q.Syscalls == nil {
		q.Syscalls = []string{}
	}
	watermark := q.SinceID
	if initial {
		watermarkQuery := `SELECT COALESCE(MAX(id), 0) FROM binary_exec_events WHERE cluster_id=$1 AND ns=$2 AND pod=$3`
		watermarkArgs := []any{c.id, q.Namespace, q.Pod}
		if q.PodUID != "" {
			watermarkArgs = append(watermarkArgs, q.PodUID)
			watermarkQuery += fmt.Sprintf(" AND (pod_uid=$%d", len(watermarkArgs))
			if q.ContainerID != "" {
				watermarkArgs = append(watermarkArgs, q.ContainerID)
				watermarkQuery += fmt.Sprintf(" OR (pod_uid='' AND COALESCE(NULLIF(container,''), data->>'containerId')=$%d)", len(watermarkArgs))
			}
			watermarkQuery += ")"
		} else if q.ContainerID != "" {
			watermarkArgs = append(watermarkArgs, q.ContainerID)
			watermarkQuery += fmt.Sprintf(" AND COALESCE(NULLIF(container,''), data->>'containerId')=$%d", len(watermarkArgs))
		}
		if err := c.s.pool.QueryRow(ctx, watermarkQuery, watermarkArgs...).Scan(&watermark); err != nil {
			return ForensicEventPage{}, err
		}
		if watermark == 0 {
			return ForensicEventPage{Events: []json.RawMessage{}}, nil
		}
	}

	query := `
		SELECT id, data
		FROM binary_exec_events
		WHERE cluster_id = $1
		  AND ns = $2
		  AND pod = $3`
	args := []any{c.id, q.Namespace, q.Pod}
	if len(q.Syscalls) > 0 {
		args = append(args, q.Syscalls)
		query += fmt.Sprintf(" AND syscall = ANY($%d::text[])", len(args))
	}
	if q.PodUID != "" {
		args = append(args, q.PodUID)
		query += fmt.Sprintf(" AND (pod_uid = $%d", len(args))
		if q.ContainerID != "" {
			args = append(args, q.ContainerID)
			query += fmt.Sprintf(" OR (pod_uid = '' AND COALESCE(NULLIF(container,''), data->>'containerId') = $%d)", len(args))
		}
		query += ")"
	} else if q.ContainerID != "" {
		args = append(args, q.ContainerID)
		query += fmt.Sprintf(" AND COALESCE(NULLIF(container,''), data->>'containerId') = $%d", len(args))
	}
	comparison, order := ">", "ASC"
	bound := watermark
	switch {
	case older:
		comparison, order, bound = "<", "DESC", q.BeforeID
	case initial:
		comparison, order = "<=", "DESC"
	default:
		bound -= cursorOverlap
		if bound < 0 {
			bound = 0
		}
	}
	args = append(args, bound, q.Limit+1)
	query += fmt.Sprintf(" AND id %s $%d ORDER BY id %s LIMIT $%d", comparison, len(args)-1, order, len(args))
	rows, err := c.s.pool.Query(ctx, query, args...)
	if err != nil {
		return ForensicEventPage{}, err
	}
	defer rows.Close()

	page := ForensicEventPage{Events: make([]json.RawMessage, 0, q.Limit)}
	for rows.Next() {
		var id int64
		var data json.RawMessage
		if err := rows.Scan(&id, &data); err != nil {
			return ForensicEventPage{}, err
		}
		if len(page.Events) == q.Limit {
			page.HasMore = true
			break
		}
		page.Events = append(page.Events, withRowID(data, id))
		if id > page.NextID {
			page.NextID = id
		}
	}
	if err := rows.Err(); err != nil {
		return ForensicEventPage{}, err
	}
	if initial || older {
		var oldest int64
		for _, raw := range page.Events {
			if id := rowIDOf(raw); id > 0 && (oldest == 0 || id < oldest) {
				oldest = id
			}
		}
		for i, j := 0, len(page.Events)-1; i < j; i, j = i+1, j-1 {
			page.Events[i], page.Events[j] = page.Events[j], page.Events[i]
		}
		page.HasOlder = page.HasMore
		page.OlderCursor = oldest
		page.HasMore = false
		if initial {
			page.NextID = watermark
		} else {
			page.NextID = q.SinceID
		}
	} else if page.NextID < q.SinceID {
		page.NextID = q.SinceID
	}
	return page, nil
}

func rowIDOf(raw json.RawMessage) int64 {
	var v struct {
		RID int64 `json:"_rid"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return 0
	}
	return v.RID
}

var AlwaysWatchedSyscalls = []string{"execve", "execveat"}

func WatchedSyscalls(selected PodWatchSelection) []string {
	out := make([]string, 0, len(selected.Syscalls)+len(selected.LSMHooks)+len(selected.Tracepoints)+len(AlwaysWatchedSyscalls))
	out = append(out, AlwaysWatchedSyscalls...)
	out = append(out, selected.Syscalls...)
	out = append(out, selected.LSMHooks...)
	return append(out, selected.Tracepoints...)
}

type PodEventDeleteResult struct {
	Runtime int64
	Anomaly int64
}

func (c *Scoped) DeletePodEvents(ctx context.Context, ns, pod string) (PodEventDeleteResult, error) {
	tx, err := c.s.pool.Begin(ctx)
	if err != nil {
		return PodEventDeleteResult{}, err
	}
	defer tx.Rollback(ctx)

	result := PodEventDeleteResult{}
	tag, err := tx.Exec(ctx,
		`DELETE FROM binary_exec_events WHERE cluster_id = $1 AND ns = $2 AND pod = $3`, c.id, ns, pod)
	if err != nil {
		return PodEventDeleteResult{}, err
	}
	result.Runtime = tag.RowsAffected()

	tag, err = tx.Exec(ctx, `
		DELETE FROM anomaly_events
		WHERE cluster_id = $1
		  AND data->>'src_namespace' = $2 AND data->>'src_pod' = $3`, c.id, ns, pod)
	if err != nil {
		return PodEventDeleteResult{}, err
	}
	result.Anomaly = tag.RowsAffected()

	if err := tx.Commit(ctx); err != nil {
		return PodEventDeleteResult{}, err
	}
	return result, nil
}

func (c *Scoped) QueryBinaryEventSummary(ctx context.Context) ([]BinaryEventSummary, error) {
	rows, err := c.s.pool.Query(ctx, `
		SELECT
			ns,
			pod,
			COALESCE(NULLIF(pod_uid, ''), '') AS pod_uid,
			COALESCE(MAX(NULLIF(pod_ip, '')), '') AS pod_ip,
			COALESCE(NULLIF(container, ''), NULLIF(data->>'containerId', '')) AS container_id,
			COALESCE(syscall, '') AS sc,
			COALESCE(NULLIF("binary", ''), NULLIF(process, ''), COALESCE(syscall, '')) AS bin,
			COUNT(*),
			MAX(ts)
		FROM binary_exec_events
		WHERE cluster_id = $1 AND syscall IN ('execve', 'execveat') AND ts > NOW() - INTERVAL '24 hours'
		GROUP BY ns, pod, pod_uid, container_id, sc, bin
		ORDER BY ns, pod, MAX(ts) DESC
		LIMIT 10000`, c.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []BinaryEventSummary
	for rows.Next() {
		var item BinaryEventSummary
		if err := rows.Scan(&item.Namespace, &item.Pod, &item.PodUID, &item.PodIP, &item.ContainerID, &item.Syscall, &item.Binary, &item.Count, &item.LastTS); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
