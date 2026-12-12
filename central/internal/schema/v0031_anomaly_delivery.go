package schema

func init() {
	DDL = append(DDL,
		`ALTER TABLE public.anomaly_events ADD COLUMN IF NOT EXISTS revision bigint`,
		`CREATE INDEX IF NOT EXISTS idx_anomaly_revision ON public.anomaly_events(cluster_id, (coalesce(revision,id)))`,
		`CREATE TABLE IF NOT EXISTS public.anomaly_group_receipts (
 cluster_id text NOT NULL,
 receipt bytea NOT NULL,
 group_id text NOT NULL,
 PRIMARY KEY (cluster_id, receipt),
 FOREIGN KEY (cluster_id, group_id) REFERENCES public.anomaly_events(cluster_id, ext_id)
 ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
)`,
		`CREATE INDEX IF NOT EXISTS idx_anomaly_group_receipts_parent ON public.anomaly_group_receipts(cluster_id, group_id)`,
	)
}
