package schema

func init() { DDL = append(DDL, v0015DDL...); DDL = append(DDL, AuditSelectionInboxDDL...) }

var v0015DDL = []string{
	`CREATE TABLE IF NOT EXISTS audit_inbox (
 id BIGSERIAL PRIMARY KEY,
 cluster_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK (kind IN ('events','log')),
 batch_key TEXT NOT NULL,
 payload JSONB NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
 processed_at TIMESTAMPTZ,
 attempts INTEGER NOT NULL DEFAULT 0,
 next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
 last_error TEXT NOT NULL DEFAULT '',
 UNIQUE(cluster_id,kind,batch_key)
 )`,
	`CREATE INDEX IF NOT EXISTS idx_audit_inbox_pending ON audit_inbox(cluster_id,id) WHERE processed_at IS NULL`,
	`CREATE INDEX IF NOT EXISTS idx_audit_inbox_retention ON audit_inbox(processed_at) WHERE processed_at IS NOT NULL`,
	`ALTER TABLE audit_log_nodes
	   ADD COLUMN IF NOT EXISTS backlog_bytes BIGINT NOT NULL DEFAULT 0,
	   ADD COLUMN IF NOT EXISTS backlog_files INTEGER NOT NULL DEFAULT 0,
	   ADD COLUMN IF NOT EXISTS lag_seconds BIGINT NOT NULL DEFAULT 0,
	   ADD COLUMN IF NOT EXISTS headroom INTEGER`,
}

var AuditSelectionInboxDDL = []string{
	`ALTER TABLE audit_inbox ADD COLUMN IF NOT EXISTS policy_selected boolean NOT NULL DEFAULT false`,
	`DO $$ DECLARE cut timestamptz; BEGIN
       SELECT applied_at INTO cut FROM schema_migrations WHERE version='0027-policy-retention';
       IF cut IS NOT NULL AND NOT EXISTS(SELECT 1 FROM schema_migrations WHERE version='0028-inbox-cutover') THEN
          UPDATE audit_inbox SET policy_selected=true WHERE processed_at IS NULL AND created_at>=cut;
          UPDATE audit_ingest_state SET pending=pending||'{"PolicySelected":true}'::jsonb
            WHERE jsonb_typeof(pending->'Event')='object' AND created_at>=cut;
          ALTER TABLE audit_inbox ALTER COLUMN policy_selected SET DEFAULT true;
          INSERT INTO schema_migrations(version) VALUES('0028-inbox-cutover') ON CONFLICT DO NOTHING;
       END IF;
    END $$`,
}
