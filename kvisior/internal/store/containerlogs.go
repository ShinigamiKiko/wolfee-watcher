package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type ContainerLogLine struct {
	Timestamp string `json:"timestamp"`
	Log       string `json:"log"`
}

const MaxContainerLogLines = 10000

func (c *Scoped) QueryContainerLogs(ctx context.Context, ns, pod, container string, sinceSeconds int64) ([]ContainerLogLine, bool, error) {
	fromTS := time.Now().Add(-time.Duration(sinceSeconds) * time.Second)
	rows, err := c.s.pool.Query(ctx,
		`SELECT ts, log FROM container_logs
		 WHERE cluster_id=$1 AND ns=$2 AND pod=$3 AND container=$4 AND ts > $5
		 ORDER BY ts DESC LIMIT $6`,
		c.id, ns, pod, container, fromTS, MaxContainerLogLines+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	lines := make([]ContainerLogLine, 0)
	for rows.Next() {
		var ts time.Time
		var l string
		if err := rows.Scan(&ts, &l); err != nil {
			continue
		}
		lines = append(lines, ContainerLogLine{Timestamp: ts.UTC().Format(time.RFC3339Nano), Log: l})
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	truncated := len(lines) > MaxContainerLogLines
	if truncated {
		lines = lines[:MaxContainerLogLines]
	}
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	return lines, truncated, nil
}

const (
	MaxStreamedLogLines = 1_000_000
	logStreamPageSize   = 20_000
)

type ContainerLogCursor struct {
	TS time.Time
	ID int64
}

func (c *Scoped) ContainerLogStart(ctx context.Context, ns, pod, container string, from time.Time, maxLines int) (ContainerLogCursor, bool, error) {
	var total int64
	if err := c.s.pool.QueryRow(ctx,
		`SELECT count(*) FROM container_logs
		 WHERE cluster_id=$1 AND ns=$2 AND pod=$3 AND container=$4 AND ts > $5`,
		c.id, ns, pod, container, from).Scan(&total); err != nil {
		return ContainerLogCursor{}, false, err
	}
	if total <= int64(maxLines) {
		return ContainerLogCursor{TS: from, ID: -1}, false, nil
	}
	var cur ContainerLogCursor
	err := c.s.pool.QueryRow(ctx,
		`SELECT ts, id FROM container_logs
		 WHERE cluster_id=$1 AND ns=$2 AND pod=$3 AND container=$4 AND ts > $5
		 ORDER BY ts DESC, id DESC OFFSET $6 LIMIT 1`,
		c.id, ns, pod, container, from, maxLines).Scan(&cur.TS, &cur.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ContainerLogCursor{TS: from, ID: -1}, false, nil
	}
	if err != nil {
		return ContainerLogCursor{}, false, err
	}
	return cur, true, nil
}

func (c *Scoped) StreamContainerLogs(ctx context.Context, ns, pod, container string, after ContainerLogCursor, until time.Time, fn func(ContainerLogLine) error) error {
	for {
		rows, err := c.s.pool.Query(ctx,
			`SELECT ts, id, log FROM container_logs
			 WHERE cluster_id=$1 AND ns=$2 AND pod=$3 AND container=$4
			   AND ts >= $5 AND ts <= $6 AND (ts, id) > ($5::timestamptz, $7::bigint)
			 ORDER BY ts, id LIMIT $8`,
			c.id, ns, pod, container, after.TS, until, after.ID, logStreamPageSize)
		if err != nil {
			return err
		}
		n := 0
		for rows.Next() {
			var l string
			if err := rows.Scan(&after.TS, &after.ID, &l); err != nil {
				rows.Close()
				return err
			}
			n++
			if err := fn(ContainerLogLine{Timestamp: after.TS.UTC().Format(time.RFC3339Nano), Log: l}); err != nil {
				rows.Close()
				return err
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if n < logStreamPageSize {
			return nil
		}
	}
}

type ContainerLogEntry struct {
	Ts  time.Time `json:"ts"`
	Log string    `json:"log"`
}

func (c *Scoped) InsertContainerLogEntries(ctx context.Context, node, ns, pod, container string, entries []ContainerLogEntry) error {
	var maxTs time.Time
	rows := make([][]any, 0, len(entries))
	for _, e := range entries {
		if e.Log == "" {
			continue
		}
		if e.Ts.After(maxTs) {
			maxTs = e.Ts
		}
		ts, keep := partitionedTS(e.Ts, ContainerLogTTL)
		if !keep {
			continue
		}
		rows = append(rows, []any{c.id, ts, ns, pod, container, e.Log})
	}
	if maxTs.IsZero() {
		return nil
	}
	key := ns + "/" + pod + "/" + container
	tx, err := c.s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var cur time.Time
	err = tx.QueryRow(ctx,
		`SELECT cursor_ts FROM log_cursors WHERE cluster_id = $1 AND key = $2 FOR UPDATE`,
		c.id, key).Scan(&cur)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil && !cur.Before(maxTs) {
		return nil
	}
	if len(rows) > 0 {
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"container_logs"},
			[]string{"cluster_id", "ts", "ns", "pod", "container", "log"}, pgx.CopyFromRows(rows)); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO log_cursors (cluster_id, key, cursor_ts, node, updated_at)
		 VALUES ($1,$2,$3,NULLIF($4,''),NOW())
		 ON CONFLICT (cluster_id, key) DO UPDATE SET cursor_ts=$3, node=NULLIF($4,''), updated_at=NOW()`,
		c.id, key, maxTs, node); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (c *Scoped) LoadLogCursors(ctx context.Context, node string) (map[string]time.Time, error) {
	q := `SELECT key, cursor_ts FROM log_cursors WHERE cluster_id = $1 AND file_offset IS NULL`
	args := []any{c.id}
	if node != "" {
		args = append(args, node)
		q += fmt.Sprintf(` AND (node = $%d OR node IS NULL)`, len(args))
	}
	rows, err := c.s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]time.Time)
	for rows.Next() {
		var key string
		var ts time.Time
		if err := rows.Scan(&key, &ts); err == nil {
			out[key] = ts
		}
	}
	return out, rows.Err()
}

type LogFileBatch struct {
	Node      string              `json:"node"`
	NS        string              `json:"ns"`
	Pod       string              `json:"pod"`
	Container string              `json:"container"`
	Source    string              `json:"source"`
	Start     int64               `json:"start"`
	End       int64               `json:"end"`
	ResetFrom *int64              `json:"resetFrom,omitempty"`
	Entries   []ContainerLogEntry `json:"entries"`
}

// File keys contain no slash, unlike legacy namespace/pod/container keys.
// Source hashes include the node, pod UID, container and file identity.
func (c *Scoped) LogFileOffset(ctx context.Context, node, source string) (int64, error) {
	var offset int64
	err := c.s.pool.QueryRow(ctx, `SELECT file_offset FROM log_cursors WHERE cluster_id=$1 AND key=$2 AND node=$3`, c.id, "file:"+source, node).Scan(&offset)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return offset, err
}

func (c *Scoped) InsertLogFileBatch(ctx context.Context, b LogFileBatch) (int64, error) {
	tx, err := c.s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	key := "file:" + b.Source
	if _, err = tx.Exec(ctx, `INSERT INTO log_cursors(cluster_id,key,node,cursor_ts,file_offset) VALUES($1,$2,$3,NOW(),0) ON CONFLICT(cluster_id,key) DO NOTHING`, c.id, key, b.Node); err != nil {
		return 0, err
	}
	var offset int64
	if err = tx.QueryRow(ctx, `SELECT file_offset FROM log_cursors WHERE cluster_id=$1 AND key=$2 AND node=$3 FOR UPDATE`, c.id, key, b.Node).Scan(&offset); err != nil {
		return 0, err
	}
	if offset != b.Start && (b.ResetFrom == nil || *b.ResetFrom != offset) {
		return offset, nil
	}
	var rows [][]any
	for _, entry := range b.Entries {
		if ts, keep := partitionedTS(entry.Ts, ContainerLogTTL); keep && entry.Log != "" {
			rows = append(rows, []any{c.id, ts, b.NS, b.Pod, b.Container, entry.Log})
		}
	}
	if len(rows) > 0 {
		if _, err = tx.CopyFrom(ctx, pgx.Identifier{"container_logs"}, []string{"cluster_id", "ts", "ns", "pod", "container", "log"}, pgx.CopyFromRows(rows)); err != nil {
			return 0, err
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE log_cursors SET file_offset=$3,updated_at=NOW() WHERE cluster_id=$1 AND key=$2`, c.id, key, b.End); err != nil {
		return 0, err
	}
	return b.End, tx.Commit(ctx)
}
