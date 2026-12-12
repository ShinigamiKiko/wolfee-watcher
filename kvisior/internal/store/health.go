package store

import "context"

// FromPool can exist while database initialization is still retrying.
func (s *Store) DatabaseReady(ctx context.Context) bool {
	if s == nil || s.pool == nil {
		return false
	}
	var ok bool
	return s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations)`).Scan(&ok) == nil && ok
}
