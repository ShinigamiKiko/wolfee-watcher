package schema

func init() {
	DDL = append(DDL, `ALTER TABLE forensic_events ADD COLUMN IF NOT EXISTS metadata JSONB`)
}
