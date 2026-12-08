package schema

func init() {
	DDL = append(DDL,
		`ALTER TABLE binary_exec_events ADD COLUMN IF NOT EXISTS seen_receipts jsonb`,
		`CREATE TABLE IF NOT EXISTS public.forensic_runtime_cutover (
    singleton boolean PRIMARY KEY CHECK (singleton), starts_at timestamptz NOT NULL
)`,
		`INSERT INTO public.forensic_runtime_cutover VALUES
    (true,date_bin(interval '5 minutes',now(),'epoch'::timestamptz)+interval '5 minutes')
ON CONFLICT DO NOTHING`,
	)
}
