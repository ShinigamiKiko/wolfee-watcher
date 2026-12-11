package schema

func init() {
	DDL = append(DDL, `ALTER TABLE public.binary_exec_events
		ADD COLUMN IF NOT EXISTS summary_container_id text GENERATED ALWAYS AS
		(COALESCE(NULLIF(data->>'containerId', ''), NULLIF(container, ''), '')) STORED`)
}
