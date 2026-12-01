package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/wolfee-watcher/kvisior/internal/hub"
)

func journalRecord(event hub.Event) (string, []byte, error) {
	// JSONB may reorder keys and whitespace when replaying an existing event.
	// Canonicalize without converting nanosecond timestamps to float64.
	decoder := json.NewDecoder(bytes.NewReader(event.Data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return "", nil, err
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return "", nil, err
	}
	key := sha256.Sum256(append([]byte(event.Type+"\x00"), canonical...))
	return fmt.Sprintf("%x", key[:]), canonical, nil
}

func (s *Store) AppendEvent(ctx context.Context, event hub.Event) error {
	key, canonical, err := journalRecord(event)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Sequence allocation must follow commit order, otherwise a cursor could
	// advance past an earlier transaction that has not committed yet.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(874120901)`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ui_event_journal(event_key,kind,data) VALUES($1,$2,$3) ON CONFLICT(event_key) DO NOTHING`, key, event.Type, canonical); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) LatestEvent(ctx context.Context, kind string) (*hub.JournalEvent, error) {
	var ev hub.JournalEvent
	err := s.pool.QueryRow(ctx, `SELECT id,kind,data FROM ui_event_stream WHERE kind=$1 ORDER BY id DESC LIMIT 1`, kind).
		Scan(&ev.ID, &ev.Event.Type, &ev.Event.Data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func (s *Store) EventsAfter(ctx context.Context, after int64, limit int) ([]hub.JournalEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT id,kind,data FROM ui_event_stream WHERE id>$1 ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]hub.JournalEvent, 0, limit)
	for rows.Next() {
		var ev hub.JournalEvent
		if err := rows.Scan(&ev.ID, &ev.Event.Type, &ev.Event.Data); err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}
