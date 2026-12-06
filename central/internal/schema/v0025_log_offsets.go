package schema

func init() {
	DDL = append(DDL, `ALTER TABLE log_cursors ADD COLUMN IF NOT EXISTS file_offset bigint CHECK (file_offset >= 0)`)
}
