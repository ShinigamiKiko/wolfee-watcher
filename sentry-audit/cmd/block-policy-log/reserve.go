package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/wolfee-watcher/sentry-audit/internal/logtail"
	bolt "go.etcd.io/bbolt"
)

const checkInterval = 5 * time.Second
const primaryChecks = 3

var (
	pending = []byte("pending")
	checks  = []byte("next-check")
	done    = []byte("delivered")
	expiry  = []byte("receipt-expiry")
)

type reserve struct {
	db   *bolt.DB
	now  func() time.Time
	send logtail.Sink
}

func openReserve(dir string, send logtail.Sink) (*reserve, error) {
	db, err := bolt.Open(filepath.Join(dir, "block-policy-reserve.db"), 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{pending, checks, done, expiry} {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &reserve{db: db, now: time.Now, send: send}, nil
}

// Big-endian timestamps order work by due time, including after a restart.
func timedKey(at time.Time, id []byte) []byte {
	return append(binary.BigEndian.AppendUint64(nil, uint64(at.UnixMilli())), id...)
}

func (s *reserve) accept(records []logtail.Record) error {
	if len(records) == 0 {
		return nil
	}
	at := s.now().Add(checkInterval)
	return s.db.Update(func(tx *bolt.Tx) error {
		for _, r := range records {
			id := []byte(r.Event.AuditID)
			if len(id) == 0 {
				return errors.New("missing auditID")
			}
			if tx.Bucket(done).Get(id) != nil || tx.Bucket(pending).Get(id) != nil {
				continue
			}
			data, err := json.Marshal(r)
			if err != nil {
				return err
			}
			if err := tx.Bucket(pending).Put(id, data); err != nil {
				return err
			}
			if err := tx.Bucket(checks).Put(timedKey(at, id), []byte{0}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *reserve) confirm(records []logtail.Record) error {
	at := s.now().Add(24 * time.Hour)
	return s.db.Update(func(tx *bolt.Tx) error {
		for _, r := range records {
			id := []byte(r.Event.AuditID)
			if err := tx.Bucket(pending).Delete(id); err != nil {
				return err
			}
			if tx.Bucket(done).Get(id) != nil {
				continue
			}
			if err := tx.Bucket(done).Put(id, []byte{1}); err != nil {
				return err
			}
			if err := tx.Bucket(expiry).Put(timedKey(at, id), nil); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *reserve) primary(ctx context.Context, records []logtail.Record) error {
	var hits []logtail.Record
	for _, r := range records {
		if len(r.PolicyHits) > 0 {
			hits = append(hits, r)
		}
	}
	if len(hits) == 0 {
		return nil
	}
	if err := s.send(ctx, hits); err != nil {
		return err
	}
	return s.confirm(hits)
}

// Limit each transaction so an audit burst cannot starve the HTTP receiver.
func due(bucket *bolt.Bucket, now time.Time) [][]byte {
	var keys [][]byte
	c := bucket.Cursor()
	for k, _ := c.First(); k != nil && binary.BigEndian.Uint64(k) <= uint64(now.UnixMilli()) && len(keys) < 128; k, _ = c.Next() {
		keys = append(keys, append([]byte(nil), k...))
	}
	return keys
}

func (s *reserve) advance(ctx context.Context) error {
	now := s.now()
	hasWork := false
	err := s.db.View(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{checks, expiry} {
			k, _ := tx.Bucket(name).Cursor().First()
			if k != nil && binary.BigEndian.Uint64(k) <= uint64(now.UnixMilli()) {
				hasWork = true
			}
		}
		return nil
	})
	if err != nil || !hasWork {
		return err
	}
	var ready []logtail.Record
	err = s.db.Update(func(tx *bolt.Tx) error {
		for _, k := range due(tx.Bucket(expiry), now) {
			if err := tx.Bucket(done).Delete(k[8:]); err != nil {
				return err
			}
			if err := tx.Bucket(expiry).Delete(k); err != nil {
				return err
			}
		}
		q := tx.Bucket(checks)
		for _, k := range due(q, now) {
			id := k[8:]
			count := min(q.Get(k)[0]+1, primaryChecks)
			if err := q.Delete(k); err != nil {
				return err
			}
			data := tx.Bucket(pending).Get(id)
			if data == nil { // The file reader already received a durable edge ACK.
				continue
			}
			if count == primaryChecks {
				var r logtail.Record
				if err := json.Unmarshal(data, &r); err != nil {
					return err
				}
				ready = append(ready, r)
			}
			// Schedule a retry before leaving the transaction or contacting the edge.
			if err := q.Put(timedKey(now.Add(checkInterval), id), []byte{count}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.deliver(ctx, ready)
}

func (s *reserve) deliver(ctx context.Context, records []logtail.Record) error {
	if len(records) == 0 {
		return nil
	}
	if err := s.send(ctx, records); err != nil {
		if errors.Is(err, logtail.ErrRejected) && len(records) > 1 {
			// Isolate an invalid record so that it cannot hold up its neighbours.
			mid := len(records) / 2
			left := s.deliver(ctx, records[:mid])
			return errors.Join(left, s.deliver(ctx, records[mid:]))
		}
		return err
	}
	if err := s.confirm(records); err != nil {
		return err
	}
	for _, r := range records {
		slog.Info("block_policy_reserve_delivered", "auditID", r.Event.AuditID, "primary_checks", primaryChecks)
	}
	return nil
}

func (s *reserve) run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.advance(ctx); err != nil && ctx.Err() == nil {
				slog.Error("block_policy_reserve_failed", "error", err)
			}
		}
	}
}
