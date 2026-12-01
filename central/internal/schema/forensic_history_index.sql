ALTER TABLE public.runtime_events
    ADD COLUMN IF NOT EXISTS namespace text GENERATED ALWAYS AS (data->>'namespace') STORED,
    ADD COLUMN IF NOT EXISTS pod text GENERATED ALWAYS AS (data->>'pod') STORED,
    ADD COLUMN IF NOT EXISTS pod_uid text GENERATED ALWAYS AS (data->>'podUID') STORED,
    ADD COLUMN IF NOT EXISTS syscall text GENERATED ALWAYS AS (data->>'syscall') STORED;

CREATE INDEX IF NOT EXISTS idx_runtime_events_forensic_keyset
    ON public.runtime_events (namespace, pod, pod_uid, ts DESC, event_id DESC)
    INCLUDE (syscall);

ALTER TABLE public.anomaly_events
    ADD COLUMN IF NOT EXISTS src_namespace text GENERATED ALWAYS AS (data->>'src_namespace') STORED,
    ADD COLUMN IF NOT EXISTS src_pod text GENERATED ALWAYS AS (data->>'src_pod') STORED,
    ADD COLUMN IF NOT EXISTS src_node text GENERATED ALWAYS AS (data->>'src_node') STORED;

CREATE INDEX IF NOT EXISTS idx_anomaly_events_forensic_history
    ON public.anomaly_events (src_namespace, src_pod, id DESC)
    WHERE silenced_at IS NULL;
