package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wolfee-watcher/anomaly-detector/internal/history"
)

func (s *Server) handleAnomalies(w http.ResponseWriter, r *http.Request) {
	s.listAnomalies(w, r, false)
}

func (s *Server) handleAnomaliesSilent(w http.ResponseWriter, r *http.Request) {
	s.listAnomalies(w, r, true)
}

type feedPage struct {
	Events      []json.RawMessage `json:"events"`
	SilencedIDs []string          `json:"silencedIDs"`
	Count       int               `json:"count"`
	OldestID    string            `json:"oldestID"`
	LastID      string            `json:"lastID"`
	Revision    string            `json:"revision"`
	HasOlder    bool              `json:"hasOlder"`
	HasMore     bool              `json:"hasMore"`
	FetchAt     time.Time         `json:"fetchAt"`
}

// ID is the stable row identity for pagination. Revision advances even when
// the only change is a group repeat or a move to/from Silent.
func (s *Server) listAnomalies(w http.ResponseWriter, r *http.Request, silent bool) {
	w.Header().Set("Content-Type", "application/json")
	q := r.URL.Query()
	limit := 200
	mode := ""
	var cursor int64
	if q.Has("limit") {
		n, err := strconv.Atoi(q.Get("limit"))
		if err != nil || n < 1 || n > 99999 {
			writeJSONError(w, 400, "invalid limit")
			return
		}
		limit = n
	}
	for _, key := range []string{"before", "afterRevision", "latest", "since"} {
		if !q.Has(key) {
			continue
		}
		n, err := strconv.ParseInt(q.Get(key), 10, 64)
		if err != nil || n < 0 || mode != "" || (silent && (key == "since" || key == "afterRevision")) || (key == "before" && n == 0) {
			writeJSONError(w, 400, "invalid or incompatible cursors")
			return
		}
		mode, cursor = key, n
	}
	if mode == "latest" {
		if cursor < 1 || cursor > 1000 {
			writeJSONError(w, 400, "latest must be between 1 and 1000")
			return
		}
		limit = int(cursor)
	}
	reverse := silent || mode == "latest" || mode == "before"
	changes := mode == "afterRevision"
	page := feedPage{Events: []json.RawMessage{}, SilencedIDs: []string{}, FetchAt: time.Now().UTC()}
	var revision int64
	if changes {
		revision = cursor
	} else if reverse && mode != "before" {
		// Read before the page. A concurrent change can then appear in both
		// responses, but cannot slip between the snapshot and the first poll.
		err := s.pool.QueryRow(r.Context(), `SELECT COALESCE(MAX(COALESCE(revision,id)),0) FROM anomaly_events WHERE cluster_id=$1`, s.base.Cluster).Scan(&revision)
		if err != nil {
			writeJSONError(w, 500, "anomaly history unavailable")
			return
		}
	}
	const projection = `SELECT id,COALESCE(revision,id),silenced_at IS NOT NULL,
 data || jsonb_build_object('id',id::text,'revision',COALESCE(revision,id)::text)
 FROM anomaly_events WHERE cluster_id=$1`
	sql := projection
	args := []any{s.base.Cluster, limit + 1}
	if changes {
		sql += " AND COALESCE(revision,id)>$3 ORDER BY COALESCE(revision,id) LIMIT $2"
		args = append(args, cursor)
	} else {
		if silent {
			sql += " AND silenced_at IS NOT NULL"
		} else {
			sql += " AND silenced_at IS NULL"
		}
		if reverse {
			if mode == "before" {
				sql += " AND id<$3"
				args = append(args, cursor)
			}
			sql += " ORDER BY id DESC LIMIT $2"
		} else {
			sql += " AND id>$3 ORDER BY id LIMIT $2"
			args = append(args, cursor)
		}
	}
	rows, err := s.pool.Query(r.Context(), sql, args...)
	if err != nil {
		writeJSONError(w, 500, "anomaly query failed")
		return
	}
	defer rows.Close()
	var oldest, last int64
	n := 0
	for rows.Next() {
		if n == limit {
			page.HasOlder = reverse
			page.HasMore = !reverse
			break
		}
		var id, rev int64
		var hidden bool
		var raw []byte
		if err := rows.Scan(&id, &rev, &hidden, &raw); err != nil {
			writeJSONError(w, 500, "invalid anomaly history row")
			return
		}
		n++
		if changes {
			revision = rev
		}
		if hidden && changes {
			page.SilencedIDs = append(page.SilencedIDs, strconv.FormatInt(id, 10))
			continue
		}
		if oldest == 0 || id < oldest {
			oldest = id
		}
		last = max(id, last)
		page.Events = append(page.Events, raw)
	}
	if rows.Err() != nil {
		writeJSONError(w, 500, "incomplete anomaly history")
		return
	}
	if reverse && !silent {
		slices.Reverse(page.Events)
	}
	if oldest != 0 {
		page.OldestID = strconv.FormatInt(oldest, 10)
	}
	if last != 0 {
		page.LastID = strconv.FormatInt(last, 10)
	}
	page.Count = len(page.Events)
	page.Revision = strconv.FormatInt(revision, 10)
	json.NewEncoder(w).Encode(page)
}

func (s *Server) handleAnomalyDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "POST or DELETE only", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSONError(w, http.StatusBadRequest, "id required")
		return
	}
	tag, err := s.pool.Exec(r.Context(),
		`DELETE FROM anomaly_events WHERE cluster_id = $1 AND id = $2`, s.base.Cluster, id)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"deleted": tag.RowsAffected()})
}

func (s *Server) handleAnomalyIngest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	var ev map[string]any
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	extID, _ := ev["id"].(string)
	if extID == "" {
		writeJSONError(w, http.StatusBadRequest, "id required")
		return
	}
	// UI-derived events are transient. Authoritative detections arrive from the sensor consumer.
	json.NewEncoder(w).Encode(map[string]any{"id": extID, "persisted": false})
}

func (s *Server) handleAnomalySilence(w http.ResponseWriter, r *http.Request) {
	s.setEventSilenced(w, r, true)
}

func (s *Server) handleAnomalyUnsilence(w http.ResponseWriter, r *http.Request) {
	s.setEventSilenced(w, r, false)
}

func (s *Server) setEventSilenced(w http.ResponseWriter, r *http.Request, silence bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSONError(w, http.StatusBadRequest, "id required")
		return
	}
	var revision string
	var data []byte
	err = history.Write(r.Context(), s.pool, s.base.Cluster, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `UPDATE anomaly_events
   SET silenced_at=CASE WHEN $3::boolean THEN NOW() ELSE NULL END,
   revision=nextval(pg_get_serial_sequence('anomaly_events','id'))
   WHERE cluster_id=$1 AND id=$2
   RETURNING revision::text,
    CASE WHEN $3 THEN jsonb_build_object('id',id::text,'revision',revision::text)
    ELSE data || jsonb_build_object('id',id::text,'revision',revision::text,'restored',true) END`, s.base.Cluster, id, silence).Scan(&revision, &data)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSONError(w, 404, "anomaly not found")
		return
	}
	if err != nil {
		writeJSONError(w, 500, "failed to update anomaly")
		return
	}
	if silence {
		s.bcast.Silenced(data)
	} else {
		s.bcast.Broadcast(data)
	}
	json.NewEncoder(w).Encode(map[string]any{"updated": 1, "revision": revision})
}

func (s *Server) handleSilents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		s.handleSilentsList(w, r)
	case http.MethodPost:
		if !s.requireAdmin(w, r) {
			return
		}
		s.handleSilentsUpsert(w, r)
	case http.MethodDelete:
		if !s.requireAdmin(w, r) {
			return
		}
		s.handleSilentsDelete(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSilentsList(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT type, key, summary, created_at FROM anomaly_silents
		 WHERE cluster_id = $1 ORDER BY created_at DESC`, s.base.Cluster)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var typ, key, summary string
		var createdAt time.Time
		if err := rows.Scan(&typ, &key, &summary, &createdAt); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"type":       typ,
			"key":        key,
			"summary":    summary,
			"created_at": createdAt.UTC().Format(time.RFC3339),
		})
	}
	json.NewEncoder(w).Encode(map[string]any{"items": out, "count": len(out)})
}

func (s *Server) handleSilentsUpsert(w http.ResponseWriter, r *http.Request) {
	var body struct{ Type, Key, Summary string }
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if body.Type != "ack" && body.Type != "fp" {
		writeJSONError(w, http.StatusBadRequest, "type must be ack|fp")
		return
	}
	if body.Key == "" {
		writeJSONError(w, http.StatusBadRequest, "key required")
		return
	}
	_, err := s.pool.Exec(r.Context(),
		`INSERT INTO anomaly_silents (cluster_id, type, key, summary)
 VALUES ($1, $2, $3, $4)
 ON CONFLICT (cluster_id, type, key) DO UPDATE SET summary = EXCLUDED.summary`,
		s.base.Cluster, body.Type, body.Key, body.Summary)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (s *Server) handleSilentsDelete(w http.ResponseWriter, r *http.Request) {
	typ := r.URL.Query().Get("type")
	key := r.URL.Query().Get("key")
	if typ == "" || key == "" {
		writeJSONError(w, http.StatusBadRequest, "type and key required")
		return
	}
	tag, err := s.pool.Exec(r.Context(),
		`DELETE FROM anomaly_silents WHERE cluster_id = $1 AND type = $2 AND key = $3`,
		s.base.Cluster, typ, key)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"deleted": tag.RowsAffected()})
}
