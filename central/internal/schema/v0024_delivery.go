package schema

func init() {
	DDL = append(DDL,
		`CREATE TABLE IF NOT EXISTS binary_exec_receipts (
 cluster_id text NOT NULL, event_hash text NOT NULL, group_hash text NOT NULL,
 PRIMARY KEY(cluster_id,event_hash),
 FOREIGN KEY(cluster_id,group_hash) REFERENCES binary_exec_events(cluster_id,event_hash) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED)`,
		`CREATE INDEX IF NOT EXISTS idx_binary_exec_receipts_group ON binary_exec_receipts(cluster_id,group_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_anomaly_forensic_pod ON anomaly_events(cluster_id,(data->>'src_namespace'),(data->>'src_pod'),id DESC) WHERE silenced_at IS NULL`,
		`ALTER TABLE alerts ADD COLUMN IF NOT EXISTS source_delivery_id text`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_source_delivery ON alerts(cluster_id,source_delivery_id) WHERE source_delivery_id IS NOT NULL`,
	)
}
