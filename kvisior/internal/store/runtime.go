package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/hub"
)

func runtimeIdentity(raw json.RawMessage) (string, time.Time, error) {
	var meta struct {
		ID json.RawMessage `json:"id"`
		Ts time.Time       `json:"ts"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return "", time.Time{}, err
	}
	id := string(meta.ID)
	if id == "" || id == "null" || id[0] != '"' {
		// Legacy numeric IDs restart at 1, so use the entire event for identity.
		sum := sha256.Sum256(raw)
		id = fmt.Sprintf("legacy:%x", sum[:])
	}
	if meta.Ts.IsZero() {
		meta.Ts = time.Now()
	}
	return id, meta.Ts, nil
}

// ValidateRuntimeEvent checks the same decoding required by durable storage.
func ValidateRuntimeEvent(raw json.RawMessage) error {
	if _, _, err := runtimeIdentity(raw); err != nil {
		return err
	}
	_, _, err := journalRecord(hub.Event{Type: "tracee_event", Data: raw})
	return err
}

func (s *Store) InsertRuntimeEvent(ctx context.Context, raw json.RawMessage) error {
	id, ts, err := runtimeIdentity(raw)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO runtime_events(event_id,ts,data) VALUES($1,$2,$3) ON CONFLICT(event_id) DO NOTHING`, id, ts, raw)
	return err
}

// PersistRuntimeBatch uses the same identities as individual inserts. The
// journal lock must be held before allocating any cursor inside the batch.
func (s *Store) PersistRuntimeBatch(ctx context.Context, records []json.RawMessage) error {
	ids := make([]string, len(records))
	times := make([]time.Time, len(records))
	keys := make([]string, len(records))
	payloads := make([]string, len(records))
	for i, raw := range records {
		id, ts, err := runtimeIdentity(raw)
		if err != nil {
			return err
		}
		key, canonical, err := journalRecord(hub.Event{Type: "tracee_event", Data: raw})
		if err != nil {
			return err
		}
		ids[i], times[i], keys[i], payloads[i] = id, ts, key, string(canonical)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(874120901)`); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO runtime_events(event_id,ts,data)
		SELECT id,ts,payload::jsonb FROM
		unnest($1::text[], $2::timestamptz[], $3::text[]) WITH ORDINALITY AS src(id,ts,payload,n)
		ORDER BY n ON CONFLICT(event_id) DO NOTHING`, ids, times, payloads)
	if err != nil {
		return err
	}
	// A separate statement makes the canonical rows visible to the reference
	// trigger. Both writes still commit atomically under the journal lock.
	_, err = tx.Exec(ctx, `
		INSERT INTO ui_event_journal(event_key,kind,data)
		SELECT key,'tracee_event',payload::jsonb FROM
		unnest($1::text[], $2::text[]) WITH ORDINALITY AS src(key,payload,n)
		ORDER BY n ON CONFLICT(event_key) DO NOTHING`, keys, payloads)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
