package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"syscall"
	"time"
)

// NewDurableForwarder opts in to write-before-send delivery. An existing PVC
// must never silently downgrade to a RAM queue on a failed open.
func NewDurableForwarder(ctx context.Context, dir string, limit int64) (*Forwarder, error) {
	f := NewForwarder()
	if f.url == "" {
		return nil, errors.New("KVISIOR_URL required for alert delivery")
	}
	// A redirect (e.g. to a maintenance page) is not an acknowledgement.
	f.require2xx = true
	f.hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("unexpected alert receiver redirect")
	}
	lockCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		q, err := NewDiskSpool(dir, limit, f.deliverStored)
		if err == nil {
			f.spool = q
			slog.Info("alert_spool_opened", "dir", dir, "capacity_bytes", limit, "pending_files", q.Status().Pending)
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("open alert spool: %w", err)
		}
		select {
		case <-lockCtx.Done():
			return nil, fmt.Errorf("waiting for alert spool writer: %w", err)
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// Enqueue returns after admission, including file and directory sync in durable
// mode. Wait for a definitive local result even when shutdown has begun.
func (f *Forwarder) Enqueue(a AlertLog) error {
	if f == nil || f.url == "" {
		return errors.New("alert delivery disabled")
	}
	a = withCluster(a)
	if f.spool == nil {
		f.q.Push(a)
		return nil
	}
	if a.DeliveryID == "" || a.Timestamp.IsZero() {
		return errors.New("durable alert requires a delivery ID and detection time")
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return f.spool.Enqueue(context.Background(), raw)
}

func (f *Forwarder) SpoolStatus() SpoolStatus {
	if f == nil || f.spool == nil {
		return SpoolStatus{}
	}
	return f.spool.Status()
}

// Compaction can merge many small admissions into a single larger file. Bound
// every HTTP request below the hub's 4 MiB limit. If a later chunk fails, the
// replay carries the same delivery IDs for already acknowledged chunks.
func (f *Forwarder) deliverStored(ctx context.Context, raws []json.RawMessage) error {
	for len(raws) > 0 {
		batch := make([]AlertLog, 0, min(len(raws), f.q.maxBatch))
		size := 0
		for len(raws) > 0 && len(batch) < f.q.maxBatch && size+len(raws[0]) <= 3<<20 {
			var a AlertLog
			if err := json.Unmarshal(raws[0], &a); err != nil || a.DeliveryID == "" || a.Timestamp.IsZero() {
				return ErrPermanentDelivery
			}
			batch = append(batch, a)
			size += len(raws[0])
			raws = raws[1:]
		}
		if len(batch) == 0 {
			return ErrPermanentDelivery
		}
		switch f.deliverBatch(ctx, batch) {
		case DeliveryOK:
		case DeliveryPermanent:
			return ErrPermanentDelivery
		default:
			return errors.New("alert receiver unavailable")
		}
	}
	return nil
}
