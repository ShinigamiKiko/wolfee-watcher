package schema

// ForensicClearDDL keeps replay boundaries independent of optional Watch settings.
const ForensicClearDDL = `CREATE TABLE IF NOT EXISTS public.forensic_clear_cutoffs (
    cluster_id text NOT NULL,
    ns text NOT NULL,
    pod text NOT NULL,
    identity_key text NOT NULL,
    cleared_at timestamptz NOT NULL,
    PRIMARY KEY (cluster_id, ns, pod, identity_key)
)`

func init() {
	DDL = append(DDL, ForensicClearDDL,
		`CREATE INDEX IF NOT EXISTS idx_forensic_clear_expiry ON public.forensic_clear_cutoffs(cleared_at)`)
}
