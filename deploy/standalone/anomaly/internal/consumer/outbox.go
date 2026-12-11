package consumer

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	alertspkg "github.com/wolfee-watcher/pkg/alerts"
)

func (c *Consumer) runOutbox(ctx context.Context) {
	for ctx.Err() == nil {
		full, err := c.drainOutbox(ctx)
		if full && err == nil {
			continue
		}
		if err != nil {
			slog.Warn("anomaly_outbox_retry", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-c.wakeOutbox:
		case <-time.After(time.Second):
		}
	}
}

func (c *Consumer) drainOutbox(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT id,data FROM anomaly_delivery_outbox ORDER BY id LIMIT 64 FOR UPDATE SKIP LOCKED`)
	if err != nil {
		return false, err
	}
	var ids []int64
	var batch []alertspkg.AlertLog
	for rows.Next() {
		var id int64
		var data []byte
		var alert alertspkg.AlertLog
		if err := rows.Scan(&id, &data); err != nil {
			rows.Close()
			return false, err
		}
		if err := json.Unmarshal(data, &alert); err != nil {
			rows.Close()
			return false, err
		}
		ids = append(ids, id)
		batch = append(batch, alert)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	if len(batch) == 0 {
		return false, nil
	}
	if !c.fwd.Deliver(ctx, batch) {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM anomaly_delivery_outbox WHERE id=ANY($1)`, ids); err != nil {
		return false, err
	}
	return len(batch) == 64, tx.Commit(ctx)
}
