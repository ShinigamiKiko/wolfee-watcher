package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wolfee-watcher/pkg/alerts/runtimepolicy"
)

type BinaryExecQuery struct {
	Namespace string
	Pod       string
	PodUID    string
	Limit     int
}

// Before firstSeen was recorded, a group's JSON retained the first event
// while the indexed timestamp advanced on every new receipt.
const runtimeHistoryData = `CASE WHEN data ? 'forensicGroup' AND NOT (data ? 'firstSeen')
 THEN data || jsonb_build_object('firstSeen',coalesce(data->'ts',data->'timestamp',to_jsonb(ts)),'ts',ts)
 ELSE data END`

// QuerySelectedRuntimeEvents returns only events selected when consumed from Kafka.
func (c *Scoped) QuerySelectedRuntimeEvents(ctx context.Context, limit int) ([]json.RawMessage, error) {
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	return c.listJSONBlobs(ctx, `SELECT `+runtimeHistoryData+` FROM binary_exec_events WHERE cluster_id=$1 AND `+runtimeHistoryWindow+` ORDER BY ts DESC, id DESC LIMIT $2`, c.id, limit)
}

// The standalone SQL producer uses the same UTF-8 fields separated by NUL.
func runtimeGroupKey(ts time.Time, syscall, cmd, process, containerID string) string {
	window := strconv.FormatInt(ts.UTC().Truncate(5*time.Minute).Unix()/300, 10)
	key := strings.Join([]string{window, syscall, cmd, process, containerID}, "\x00")
	return fmt.Sprintf("fg4:%x", sha256.Sum256([]byte(key)))
}

// A rendered command line loses argv boundaries. Preserve the executable,
// caller identity and result as well as the original five-minute dimensions.
func executionGroupKey(base, path string, ev map[string]json.RawMessage) string {
	var args struct {
		Argv []string `json:"argv"`
	}
	var source struct {
		ReturnValue *int64 `json:"returnValue"`
	}
	_ = json.Unmarshal(ev["args"], &args)
	_ = json.Unmarshal(ev["source"], &source)
	key, _ := json.Marshal([]any{base, path, args.Argv, ev["uid"], source.ReturnValue})
	return fmt.Sprintf("fg5:%x", sha256.Sum256(key))
}

// Tracee places the destination port in the sockaddr, while cmdline can
// contain just the IP. Both numeric and string ports describe the same peer.
func connectionGroupKey(base string, raw json.RawMessage) string {
	var args map[string]json.RawMessage
	_ = json.Unmarshal(raw, &args)
	var addr map[string]any
	for _, name := range []string{"addr", "address", "sockaddr"} {
		if json.Unmarshal(args[name], &addr) == nil && addr != nil {
			break
		}
	}
	ip, port := addr["sin_addr"], addr["sin_port"]
	if ip == nil {
		ip = addr["sin6_addr"]
	}
	if port == nil {
		port = addr["sin6_port"]
	}
	if port == nil {
		_ = json.Unmarshal(args["port"], &port)
	}
	if ip == nil && port == nil {
		return base
	}
	key, _ := json.Marshal([]any{base, ip, fmt.Sprint(port)})
	return fmt.Sprintf("fg5:%x", sha256.Sum256(key))
}

// Legacy groups may contain a numeric epoch or a Tracee RFC3339 string.
const priorTime = `coalesce(binary_exec_events.data->'firstSeen',binary_exec_events.data->'ts',binary_exec_events.data->'timestamp')`
const earliestGroupTime = `LEAST(EXCLUDED.ts, binary_exec_events.ts,
 CASE jsonb_typeof(` + priorTime + `)
      WHEN 'number' THEN to_timestamp((` + priorTime + `)::double precision)
      WHEN 'string' THEN ((` + priorTime + `) #>> '{}')::timestamptz
 END)`

// Federated snapshots can be ahead of local delivery. Only new local
// receipts advance this counter. The old JSONB set is read-only after upgrade.
const localReceiptCount = `coalesce(binary_exec_events.local_receipt_count,
 (binary_exec_events.seen_receipts->>'count')::bigint,0) + EXCLUDED.local_receipt_count`

// Receipts used to be scoped to a single group. Preserve that scope even
// for sources that reuse an id across windows. The deferred FK guarantees
// that the receipt and group commit together and that Clear removes both.
// A conflict still reaches the parent so an enriched replay can repair it.
const persistRuntimeGroup = `WITH legacy AS (
 SELECT event_hash FROM binary_exec_events
 WHERE cluster_id=$1 AND event_hash IN ($3,$16) AND seen_receipts ? $15::text
), eligible AS (
 SELECT 1 WHERE ` + runtimeWriteAllowed + `
 AND NOT EXISTS (SELECT 1 FROM legacy WHERE event_hash<>$3)
), accepted AS (
 INSERT INTO binary_exec_receipts(cluster_id,event_hash,group_hash)
 SELECT $1,$3::text||':'||$15::text,$3 FROM eligible
 WHERE NOT EXISTS (SELECT 1 FROM legacy)
 ON CONFLICT DO NOTHING RETURNING 1
)
 INSERT INTO binary_exec_events
 (cluster_id,event_id,event_hash,ts,ns,pod,pod_uid,pod_ip,container,node,"binary",process,cmdline,data,local_receipt_count)
 SELECT $1,NULLIF($2,''),$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
         $14::jsonb||jsonb_build_object('forensicGroup',$3::text,'repeatCount',1,'firstSeen',$4::timestamptz),
         CASE WHEN EXISTS (SELECT 1 FROM accepted) THEN 1 ELSE 0 END
 FROM eligible
 ON CONFLICT(cluster_id,event_hash) DO UPDATE SET
 id=GREATEST(binary_exec_events.id,EXCLUDED.id),
 ts=GREATEST(binary_exec_events.ts,EXCLUDED.ts),
 ns=COALESCE(NULLIF(binary_exec_events.ns,''),EXCLUDED.ns),
 pod=COALESCE(NULLIF(binary_exec_events.pod,''),EXCLUDED.pod),
 pod_uid=COALESCE(NULLIF(binary_exec_events.pod_uid,''),EXCLUDED.pod_uid),
 pod_ip=COALESCE(NULLIF(binary_exec_events.pod_ip,''),EXCLUDED.pod_ip),
 local_receipt_count=` + localReceiptCount + `,
 data=binary_exec_events.data || jsonb_build_object(
   'ts',GREATEST(binary_exec_events.ts,EXCLUDED.ts),
   'firstSeen',` + earliestGroupTime + `,
   'namespace',COALESCE(NULLIF(binary_exec_events.ns,''),EXCLUDED.ns),
   'pod',COALESCE(NULLIF(binary_exec_events.pod,''),EXCLUDED.pod),
   'podUID',COALESCE(NULLIF(binary_exec_events.pod_uid,''),EXCLUDED.pod_uid),
   'podIP',COALESCE(NULLIF(binary_exec_events.pod_ip,''),EXCLUDED.pod_ip),
   'repeatCount',greatest((binary_exec_events.data->>'repeatCount')::bigint,` + localReceiptCount + `))
 WHERE EXCLUDED.local_receipt_count=1
    OR (binary_exec_events.ns='' AND EXCLUDED.ns<>'')
    OR (binary_exec_events.pod='' AND EXCLUDED.pod<>'')
    OR (binary_exec_events.pod_uid='' AND EXCLUDED.pod_uid<>'')
    OR (binary_exec_events.pod_ip='' AND EXCLUDED.pod_ip<>'')`

func (c *Scoped) PersistSelectedRuntimeEvent(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	return c.PersistSelectedRuntimeEventAt(ctx, raw, time.Time{})
}

// The broker timestamp is stable across redelivery of a legacy record
// lacking source time. Only non-Kafka callers fall back to ingestion time.
func (c *Scoped) PersistSelectedRuntimeEventAt(ctx context.Context, raw json.RawMessage, fallbackTs time.Time) (json.RawMessage, error) {
	var ev map[string]json.RawMessage
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, fmt.Errorf("binary event JSON: %w", err)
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
	ns := get("namespace", "ns")
	pod := get("pod")
	timeFields := make(map[string]any, 2)
	for _, key := range []string{"ts", "timestamp"} {
		if raw, ok := ev[key]; ok {
			var value any
			if json.Unmarshal(raw, &value) == nil {
				timeFields[key] = value
			}
		}
	}
	ts := runtimepolicy.EventTime(timeFields, fallbackTs)
	hasEventTime := !ts.IsZero()
	if !hasEventTime {
		ts = time.Now()
	}
	hash := sha256.Sum256(raw)
	eventID := get("event_id", "eventId", "id")
	if stable := get("event_id"); stable != "" {
		hash = sha256.Sum256([]byte("tracee/event/v1:" + stable))
	}
	eventHash := hex.EncodeToString(hash[:])
	args := []any{c.id, eventID, eventHash, ts, ns, pod, get("pod_uid", "podUID"), get("pod_ip", "podIP"), get("containerId", "container_id", "container"), get("node"), get("execpath", "binary"), get("process"), get("cmdline"), raw}
	// RETURNING exposes the committed group to SSE. An unchanged delivery has no update to publish.
	write := func(query string, values ...any) (json.RawMessage, error) {
		var stored json.RawMessage
		// One round-trip, one implicit transaction. The second statement has a
		// fresh READ COMMITTED snapshot after any concurrent Clear completed.
		batch := &pgx.Batch{}
		batch.Queue("SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))", forensicClearLock(c.id, ns, pod))
		batch.Queue(query+" RETURNING data", values...)
		results := c.s.pool.SendBatch(ctx, batch)
		if _, err := results.Exec(); err != nil {
			_ = results.Close()
			return nil, err
		}
		err := results.QueryRow().Scan(&stored)
		if closeErr := results.Close(); closeErr != nil {
			return nil, closeErr
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return stored, err
	}
	sc, containerID := get("syscall"), get("containerId", "container_id")
	baseKey := runtimeGroupKey(ts, sc, get("cmdline", "execpath"), get("process"), containerID)
	groupKey := baseKey
	switch sc {
	case "execve", "execveat":
		groupKey = executionGroupKey(baseKey, get("execpath", "binary"), ev)
	case "connect":
		groupKey = connectionGroupKey(baseKey, ev["args"])
	}
	var repeats int64
	if group := get("forensicGroup"); group != "" && json.Unmarshal(ev["repeatCount"], &repeats) == nil && repeats > 0 {
		args[2] = fmt.Sprintf("federated:%x", sha256.Sum256([]byte(group)))
		if group == baseKey || group == groupKey {
			args[2] = group
		}
		return write(`INSERT INTO binary_exec_events
 (cluster_id,event_id,event_hash,ts,ns,pod,pod_uid,pod_ip,container,node,"binary",process,cmdline,data)
 SELECT $1,NULLIF($2,''),$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14 WHERE `+runtimeWriteAllowed+`
 ON CONFLICT(cluster_id,event_hash) DO UPDATE SET id=GREATEST(binary_exec_events.id,EXCLUDED.id),data=EXCLUDED.data,ts=EXCLUDED.ts
 WHERE (binary_exec_events.data->>'repeatCount')::bigint < (EXCLUDED.data->>'repeatCount')::bigint`, args...)
	}
	if sc != "" && containerID != "" && hasEventTime {
		starts := c.s.runtimeGroupCutover.Load()
		if starts == nil {
			var at time.Time
			if err := c.s.pool.QueryRow(ctx, "SELECT starts_at FROM public.forensic_runtime_cutover WHERE singleton").Scan(&at); err != nil {
				return nil, err
			}
			c.s.runtimeGroupCutover.Store(&at)
			starts = &at
		}
		if !ts.Before(*starts) {
			args[2] = groupKey
			receipt := eventHash
			if eventID != "" {
				receipt = fmt.Sprintf("%x", sha256.Sum256([]byte("tracee/event/v1:"+eventID)))
			}
			// A pre-upgrade fg4 row may already own this exact execution.
			args = append(args, receipt, baseKey)
			return write(persistRuntimeGroup, args...)
		}
	}
	// Replay of windows preceding the migration must still find its original row.
	if sc := get("syscall"); (sc == "execve" || sc == "execveat") && get("containerId", "container_id") != "" && (ev["ts"] != nil || ev["timestamp"] != nil) {
		var argv struct {
			Argv []string `json:"argv"`
		}
		_ = json.Unmarshal(ev["args"], &argv)
		key, _ := json.Marshal([]any{ts.UTC().Truncate(5 * time.Minute), get("containerId", "container_id"), get("execpath", "binary"), get("cmdline"), argv.Argv, get("process")})
		group := fmt.Sprintf("exec5:%x", sha256.Sum256(key))
		args[2] = group
		args = append(args, eventHash)
		return write(`WITH accepted AS (
 INSERT INTO binary_exec_receipts(cluster_id,event_hash,group_hash) SELECT $1,$15,$3 WHERE `+runtimeWriteAllowed+`
 ON CONFLICT DO NOTHING RETURNING 1)
 INSERT INTO binary_exec_events (cluster_id,event_id,event_hash,ts,ns,pod,pod_uid,pod_ip,container,node,"binary",process,cmdline,data)
 SELECT $1,NULLIF($2,''),$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb||jsonb_build_object('forensicGroup',$3::text,'repeatCount',1,'firstSeen',$4::timestamptz) FROM accepted
 ON CONFLICT(cluster_id,event_hash) DO UPDATE SET id=GREATEST(binary_exec_events.id,EXCLUDED.id),ts=GREATEST(binary_exec_events.ts,EXCLUDED.ts),
 data=binary_exec_events.data || jsonb_build_object(
   'firstSeen',`+earliestGroupTime+`,
   'ts',GREATEST(binary_exec_events.ts,EXCLUDED.ts),
   'repeatCount',(binary_exec_events.data->>'repeatCount')::bigint+1)
 `, args...)
	}
	return write(`INSERT INTO binary_exec_events
 (cluster_id,event_id,event_hash,ts,ns,pod,pod_uid,pod_ip,container,node,"binary",process,cmdline,data)
 SELECT $1,NULLIF($2,''),$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14 WHERE `+runtimeWriteAllowed+`
 ON CONFLICT(cluster_id,event_hash) DO NOTHING`, args...)
}

func (c *Scoped) QueryBinaryExecEvents(ctx context.Context, q BinaryExecQuery) ([]json.RawMessage, error) {
	if q.Limit <= 0 || q.Limit > 10000 {
		q.Limit = 10000
	}
	query := `SELECT ` + runtimeHistoryData + ` FROM binary_exec_events WHERE cluster_id = $1 AND syscall IN ('execve', 'execveat') AND ` + runtimeHistoryWindow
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
	Namespace    string
	Pod          string
	PodUID       string
	ContainerID  string
	ContainerIDs []string
	PodIP        string
	Syscalls     []string
	SinceID      int64
	BeforeID     int64
	Limit        int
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
	initialPageLimit    = 200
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
	args := []any{c.id, q.Namespace, q.Pod}
	filter := ` FROM binary_exec_events WHERE cluster_id=$1 AND ns=$2 AND pod=$3 AND ` + runtimeHistoryWindow + ` AND ` +
		PodHistoryPredicate(q.PodUID, historyContainerIDs(q.ContainerID, q.ContainerIDs), q.PodIP, &args)
	if len(q.Syscalls) > 0 {
		args = append(args, q.Syscalls)
		filter += fmt.Sprintf(" AND syscall = ANY($%d::text[])", len(args))
	}
	watermark := q.SinceID
	if initial {
		if err := c.s.pool.QueryRow(ctx, "SELECT COALESCE(MAX(id), 0)"+filter, args...).Scan(&watermark); err != nil {
			return ForensicEventPage{}, err
		}
		if watermark == 0 {
			return ForensicEventPage{Events: []json.RawMessage{}}, nil
		}
	}
	query := "SELECT id, " + runtimeHistoryData + filter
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
	Runtime   int64
	Anomaly   int64
	ClearedAt time.Time
}

func (c *Scoped) DeletePodEvents(ctx context.Context, ns, pod, podUID, containerID string, additionalIDs ...string) (PodEventDeleteResult, error) {
	ids := historyContainerIDs(containerID, additionalIDs)
	if podUID == "" && len(ids) == 0 {
		return PodEventDeleteResult{}, errors.New("pod UID or container ID required")
	}
	tx, err := c.s.pool.Begin(ctx)
	if err != nil {
		return PodEventDeleteResult{}, err
	}
	defer tx.Rollback(ctx)

	result := PodEventDeleteResult{}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", forensicClearLock(c.id, ns, pod)); err != nil {
		return result, err
	}
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&result.ClearedAt); err != nil {
		return result, err
	}
	if err := c.recordWatchClear(ctx, tx, ns, pod, podUID, ids, result.ClearedAt); err != nil {
		return PodEventDeleteResult{}, err
	}
	tag, err := tx.Exec(ctx,
		`DELETE FROM binary_exec_events WHERE cluster_id = $1 AND ns = $2 AND pod = $3
		  AND (($4<>'' AND pod_uid=$4) OR (pod_uid='' AND summary_container_id=ANY($5::text[])))`, c.id, ns, pod, podUID, ids)
	if err != nil {
		return PodEventDeleteResult{}, err
	}
	result.Runtime = tag.RowsAffected()

	tag, err = tx.Exec(ctx, `
		DELETE FROM anomaly_events
		WHERE cluster_id = $1
		  AND data->>'src_namespace' = $2 AND data->>'src_pod' = $3
		  AND ( ($4<>'' AND COALESCE(NULLIF(data->>'src_pod_uid',''),NULLIF(data->>'pod_uid',''),data->>'podUID','')=$4)
		OR (COALESCE(NULLIF(data->>'src_pod_uid',''),NULLIF(data->>'pod_uid',''),data->>'podUID','')=''
		AND COALESCE(NULLIF(data->>'src_container_id',''), NULLIF(data->>'container_id',''),data->>'containerId','')=ANY($5::text[])))`, c.id, ns, pod, podUID, ids)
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
			summary_container_id AS container_id,
			COALESCE(syscall, '') AS sc,
			COALESCE(NULLIF("binary", ''), NULLIF(process, ''), COALESCE(syscall, '')) AS bin,
			SUM(COALESCE((data->>'repeatCount')::bigint,1))::bigint,
			MAX(ts)
		FROM binary_exec_events
		WHERE cluster_id = $1 AND `+runtimeHistoryWindow+`
		GROUP BY ns, pod, pod_uid, container_id, sc, bin
		ORDER BY ns, pod, MAX(ts) DESC`, c.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []BinaryEventSummary{}
	for rows.Next() {
		var item BinaryEventSummary
		if err := rows.Scan(&item.Namespace, &item.Pod, &item.PodUID, &item.PodIP, &item.ContainerID, &item.Syscall, &item.Binary, &item.Count, &item.LastTS); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
