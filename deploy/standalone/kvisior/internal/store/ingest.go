package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	AuditEventTTL    = 24 * time.Hour
	ForensicEventTTL = 24 * time.Hour
	ContainerLogTTL  = 24 * time.Hour
)

type IncomingAlert struct {
	Timestamp   *time.Time
	DeliveryID  string
	Source      string
	DetType     string
	RuleID      string
	RuleName    string
	Severity    string
	Namespace   string
	Target      string
	Syscall     string
	Detail      string
	Fingerprint string
	Data        json.RawMessage
}

func (s *Store) InsertAlerts(ctx context.Context, alerts []IncomingAlert) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, a := range alerts {
		data := a.Data
		if len(data) == 0 {
			data = json.RawMessage(`{}`)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO alerts
			  (source, det_type, rule_id, rule_name, severity, namespace, target, syscall, detail, fingerprint, data, delivery_id)
			SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULLIF($12,'')
            WHERE EXISTS (SELECT 1 FROM runtime_policies WHERE enabled AND id=$3 AND COALESCE(active_from,updated_at) <= COALESCE($13::timestamptz,now()))
			ON CONFLICT (delivery_id) DO NOTHING`,
			a.Source, a.DetType, a.RuleID, a.RuleName, a.Severity,
			a.Namespace, a.Target, a.Syscall, a.Detail, a.Fingerprint, data, a.DeliveryID, a.Timestamp); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) LoadAlertRules(ctx context.Context, detType string) ([]json.RawMessage, error) {
	q := `SELECT data FROM runtime_policies WHERE alert_only = TRUE AND enabled = TRUE`
	args := []interface{}{}
	if detType != "" {
		args = append(args, detType)
		q += ` AND det_type = $1`
	}
	return s.listJSONBlobs(ctx, q, args...)
}

func (s *Store) GetEnabledIntegration(ctx context.Context, kind string) (json.RawMessage, bool, error) {
	var cfg json.RawMessage
	err := s.pool.QueryRow(ctx,
		`SELECT config FROM integrations WHERE kind = $1 AND enabled = TRUE`, kind).Scan(&cfg)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {

		return nil, false, err
	}
	return cfg, true, nil
}

func (s *Store) InsertAuditEvent(ctx context.Context, raw json.RawMessage) error {
	var meta struct {
		ID        string    `json:"id"`
		Timestamp time.Time `json:"timestamp"`
		User      string    `json:"user"`
		Kind      string    `json:"kind"`
		Namespace string    `json:"namespace"`
		Resource  string    `json:"resource"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return fmt.Errorf("audit event meta: %w", err)
	}
	ts := meta.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(874120902)`); err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO audit_events (ts, "user", kind, ns, resource, data, event_id)
		 VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,'')) ON CONFLICT (event_id) DO NOTHING`,
		ts, meta.User, meta.Kind, meta.Namespace, meta.Resource, raw, meta.ID)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) QueryAuditEventsSince(ctx context.Context, since string, limit int) ([]json.RawMessage, string, error) {
	sinceID, _ := strconv.ParseInt(since, 10, 64)
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, data FROM audit_events WHERE id > $1 ORDER BY id LIMIT $2`,
		sinceID, limit)
	if err != nil {
		return nil, since, err
	}
	defer rows.Close()
	events := make([]json.RawMessage, 0, limit)
	lastID := since
	if lastID == "" {
		lastID = "0"
	}
	for rows.Next() {
		var id int64
		var data json.RawMessage
		if err := rows.Scan(&id, &data); err != nil {
			continue
		}
		events = append(events, data)
		lastID = strconv.FormatInt(id, 10)
	}
	return events, lastID, rows.Err()
}

func (s *Store) RecentAuditEvents(ctx context.Context, limit int) ([]json.RawMessage, error) {
	if limit < 1 || limit > 500 {
		return nil, fmt.Errorf("invalid limit")
	}
	return s.listJSONBlobs(ctx, `SELECT data FROM audit_events ORDER BY id DESC LIMIT $1`, limit)
}

type ForensicEntry struct {
	Path      string          `json:"path"`
	Op        string          `json:"op"`
	Size      int64           `json:"size"`
	Mtime     string          `json:"mtime"`
	SHA256    string          `json:"sha256,omitempty"`
	SnappedAt string          `json:"snapped_at"`
	Metadata  json.RawMessage `json:"metadata,omitempty"`
}

func (s *Store) InsertForensicEvents(ctx context.Context, ns, pod string, entries []ForensicEntry) error {
	if len(entries) == 0 {
		return nil
	}
	paths := make([]string, len(entries))
	ops := make([]string, len(entries))
	sizes := make([]int64, len(entries))
	mtimes := make([]string, len(entries))
	shas := make([]string, len(entries))
	snaps := make([]string, len(entries))
	metadata := make([]string, len(entries))
	for i, e := range entries {
		paths[i], ops[i], sizes[i] = e.Path, e.Op, e.Size
		mtimes[i], shas[i], snaps[i] = e.Mtime, e.SHA256, e.SnappedAt
		metadata[i] = string(e.Metadata)
		if metadata[i] == "" {
			metadata[i] = "null"
		}
	}
	_, err := s.pool.Exec(ctx,
		`INSERT INTO forensic_events (ns, pod, path, op, size, mtime, sha256, snapped_at, metadata)
		 SELECT $1, $2, u.path, u.op, u.size, u.mtime, u.sha, u.snap, u.metadata::jsonb FROM unnest($3::text[], $4::text[], $5::bigint[], $6::text[], $7::text[], $8::text[], $9::text[]) AS u(path,op,size,mtime,sha,snap,metadata)
		 ON CONFLICT (ns, pod, path, op, snapped_at) DO NOTHING`,
		ns, pod, paths, ops, sizes, mtimes, shas, snaps, metadata)
	return err
}

func (s *Store) ForensicPage(ctx context.Context, ns, pod string, after int64, limit int) ([]ForensicEntry, string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id,path,op,size,mtime,sha256,snapped_at,metadata FROM forensic_events WHERE ns=$1 AND pod=$2 AND ($3::bigint=0 OR id<$3) AND ts>now()-interval '24 hours' ORDER BY id DESC LIMIT $4`, ns, pod, after, limit+1)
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
		if err := rows.Scan(&id, &e.Path, &e.Op, &e.Size, &e.Mtime, &sha, &e.SnappedAt, &e.Metadata); err != nil {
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

func (s *Store) QueryForensicEvents(ctx context.Context, ns, pod string) ([]ForensicEntry, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT path, op, size, mtime, sha256, snapped_at, metadata
		 FROM forensic_events
		 WHERE ns=$1 AND pod=$2 AND ts > NOW() - INTERVAL '24 hours'
		 ORDER BY ts`,
		ns, pod)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := make([]ForensicEntry, 0)
	for rows.Next() {
		var e ForensicEntry
		var sha *string
		if err := rows.Scan(&e.Path, &e.Op, &e.Size, &e.Mtime, &sha, &e.SnappedAt, &e.Metadata); err != nil {
			continue
		}
		if sha != nil {
			e.SHA256 = *sha
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

func (s *Store) UpsertForensicWatch(ctx context.Context, ns, pod string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO forensic_watches (key, ns, pod, started_at, active)
		VALUES ($1,$2,$3,NOW(),TRUE)
		ON CONFLICT (key) DO UPDATE SET active=TRUE, started_at=NOW()`,
		ns+"/"+pod, ns, pod)
	return err
}

func (s *Store) DeleteForensicWatch(ctx context.Context, ns, pod string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM forensic_watches WHERE key=$1`, ns+"/"+pod)
	return err
}

type ContainerLogLine struct {
	Timestamp string `json:"timestamp"`
	Log       string `json:"log"`
}

func (s *Store) QueryContainerLogs(ctx context.Context, ns, pod, container string, sinceSeconds int64) ([]ContainerLogLine, error) {
	fromTS := time.Now().Add(-time.Duration(sinceSeconds) * time.Second)
	rows, err := s.pool.Query(ctx,
		`SELECT ts, log FROM container_logs
		 WHERE ns=$1 AND pod=$2 AND container=$3 AND ts > $4
		 ORDER BY ts LIMIT 10000`,
		ns, pod, container, fromTS)
	if err != nil {
		return nil, err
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
	return lines, rows.Err()
}

type ContainerLogEntry struct {
	Ts             time.Time `json:"ts"`
	Log            string    `json:"log"`
	DeliveryID     string    `json:"delivery_id"`
	Stream         string    `json:"stream,omitempty"`
	Flag           string    `json:"flag,omitempty"`
	RawBase64      string    `json:"raw_base64,omitempty"`
	ParseError     string    `json:"parse_error,omitempty"`
	FragmentID     string    `json:"fragment_id,omitempty"`
	FragmentOffset int64     `json:"fragment_offset,omitempty"`
	FragmentFinal  bool      `json:"fragment_final,omitempty"`
}

func (s *Store) InsertContainerLogEntries(ctx context.Context, node, ns, pod, container string, entries []ContainerLogEntry) error {
	hasIDs := false
	for _, e := range entries {
		if e.DeliveryID != "" {
			hasIDs = true
			break
		}
	}
	if hasIDs {
		timestamps := make([]time.Time, 0, len(entries))
		logs, ids := make([]string, 0, len(entries)), make([]string, 0, len(entries))
		metadata := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.DeliveryID == "" {
				return fmt.Errorf("mixed log delivery protocols")
			}
			timestamps, logs, ids = append(timestamps, e.Ts), append(logs, e.Log), append(ids, e.DeliveryID)
			meta, err := json.Marshal(map[string]interface{}{"stream": e.Stream, "flag": e.Flag, "raw_base64": e.RawBase64, "parse_error": e.ParseError, "fragment_id": e.FragmentID, "fragment_offset": e.FragmentOffset, "fragment_final": e.FragmentFinal})
			if err != nil {
				return err
			}
			metadata = append(metadata, string(meta))
		}
		_, err := s.pool.Exec(ctx, `INSERT INTO container_logs (ts, ns, pod, container, log, delivery_id, metadata)
		 SELECT u.ts, $1, $2, $3, u.log, u.delivery_id, u.metadata::jsonb FROM unnest($4::timestamptz[], $5::text[], $6::text[], $7::text[]) AS u(ts, log, delivery_id, metadata)
		 ON CONFLICT (delivery_id) DO NOTHING`, ns, pod, container, timestamps, logs, ids, metadata)
		return err
	}
	var maxTs time.Time
	rows := make([][]interface{}, 0, len(entries))
	for _, e := range entries {
		if e.Log == "" {
			continue
		}
		rows = append(rows, []interface{}{e.Ts, ns, pod, container, e.Log})
		if e.Ts.After(maxTs) {
			maxTs = e.Ts
		}
	}
	if len(rows) == 0 {
		return nil
	}
	key := ns + "/" + pod + "/" + container
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var cur time.Time
	err = tx.QueryRow(ctx,
		`SELECT cursor_ts FROM log_cursors WHERE key = $1 FOR UPDATE`, key).Scan(&cur)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil && !cur.Before(maxTs) {
		return nil
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"container_logs"},
		[]string{"ts", "ns", "pod", "container", "log"}, pgx.CopyFromRows(rows)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO log_cursors (key, cursor_ts, node, updated_at) VALUES ($1,$2,NULLIF($3,''),NOW())
		 ON CONFLICT (key) DO UPDATE SET cursor_ts=$2, node=NULLIF($3,''), updated_at=NOW()`,
		key, maxTs, node); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) LoadLogCursors(ctx context.Context, node string) (map[string]time.Time, error) {
	q, args := `SELECT key, cursor_ts FROM log_cursors`, []interface{}{}
	if node != "" {
		q += ` WHERE node = $1 OR node IS NULL`
		args = append(args, node)
	}
	rows, err := s.pool.Query(ctx, q, args...)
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

func (s *Store) PutSnapshotCache(ctx context.Context, key string, data []byte, etag string) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO snapshot_cache (key, data, etag, updated_at) VALUES ($1,$2,$3,NOW())
		 ON CONFLICT (key) DO UPDATE SET data=$2, etag=$3, updated_at=NOW()`,
		key, data, etag)
	return err
}

func (s *Store) GetSnapshotCache(ctx context.Context, key string) ([]byte, string, error) {
	var data []byte
	var etag string
	err := s.pool.QueryRow(ctx,
		`SELECT data, etag FROM snapshot_cache WHERE key=$1`, key).Scan(&data, &etag)
	if err != nil {
		return nil, "", err
	}
	return data, etag, nil
}

func (s *Store) sweepIngested(ctx context.Context) {
	if _, err := s.pool.Exec(ctx, `DELETE FROM forensic_pod_hourly WHERE hour<now()-interval '48 hours' OR total=0`); err != nil {
		log.Printf("[store] forensic hourly retention: %v", err)
	}
	for _, t := range []struct {
		table string
		ttl   time.Duration
	}{
		{"runtime_events", AuditEventTTL},
		{"ui_event_journal", AuditEventTTL},
		{"audit_events", AuditEventTTL},
		{"forensic_events", ForensicEventTTL},
		{"container_logs", ContainerLogTTL},
	} {
		tag, err := s.pool.Exec(ctx,
			fmt.Sprintf(`DELETE FROM %s WHERE %s < NOW() - $1::interval`, t.table, retentionColumn(t.table)),
			fmt.Sprintf("%d seconds", int64(t.ttl.Seconds())))
		if err != nil {
			log.Printf("[store] %s retention sweep: %v", t.table, err)
			continue
		}
		if n := tag.RowsAffected(); n > 0 {
			log.Printf("[store] %s retention sweep: %d expired rows dropped", t.table, n)
		}
	}

	if tag, err := s.pool.Exec(ctx,
		`DELETE FROM log_cursors WHERE updated_at < NOW() - INTERVAL '48 hours'`); err != nil {
		log.Printf("[store] log_cursors retention sweep: %v", err)
	} else if n := tag.RowsAffected(); n > 0 {
		log.Printf("[store] log_cursors retention sweep: %d stale cursor(s) dropped", n)
	}
}

func retentionColumn(table string) string {
	if table == "ui_event_journal" {
		return "created_at"
	}
	if table == "runtime_events" {
		return "ingested_at"
	}
	return "ts"
}

func (s *Store) WatchActive(ctx context.Context, ns, pod string) (bool, error) {
	var active bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM forensic_watches WHERE key=$1 AND active)`, ns+"/"+pod).Scan(&active)
	return active, err
}
