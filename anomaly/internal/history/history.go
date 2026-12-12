// Package history coordinates writes to the per-cluster anomaly change feed.
package history

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Inserts use the generated ID as their initial revision. Updates allocate
// another value from the same sequence but preserve the visible ID. Take the
// lock before allocating either, so concurrent writes cannot commit in reverse
// revision order and slip behind a reader's high-water mark.
func Write(ctx context.Context, pool *pgxpool.Pool, cluster string, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('anomaly-feed:' || $1::text,0))`, cluster); err != nil {
			return err
		}
		return fn(tx)
	})
}
