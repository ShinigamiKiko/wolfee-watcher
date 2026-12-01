-- Install the view before switching readers. Enable the reference trigger only
-- after all readers use ui_event_stream during a rolling upgrade.
ALTER TABLE public.ui_event_journal ALTER COLUMN data DROP NOT NULL;
ALTER TABLE public.ui_event_journal ADD COLUMN IF NOT EXISTS runtime_event_id text
    REFERENCES public.runtime_events(event_id) ON DELETE CASCADE;
ALTER TABLE public.ui_event_journal ADD COLUMN IF NOT EXISTS audit_event_id bigint
    REFERENCES public.audit_events(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS ui_journal_runtime_ref ON public.ui_event_journal(runtime_event_id)
    WHERE runtime_event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ui_journal_audit_ref ON public.ui_event_journal(audit_event_id)
    WHERE audit_event_id IS NOT NULL;
CREATE OR REPLACE VIEW public.ui_event_stream AS
SELECT j.id,j.event_key,j.kind,coalesce(r.data,a.data,j.data) AS data,j.created_at
FROM public.ui_event_journal j
-- Keep cursor pages as bounded index lookups even with millions of source rows.
-- OFFSET 0 prevents flattening these lookups into full-table hash joins.
LEFT JOIN LATERAL (
    SELECT data FROM public.runtime_events WHERE event_id=j.runtime_event_id OFFSET 0
) r ON true
LEFT JOIN LATERAL (
    SELECT data FROM public.audit_events WHERE id=j.audit_event_id OFFSET 0
) a ON true;

CREATE OR REPLACE FUNCTION public.reference_ui_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE target_runtime text; target_audit bigint;
BEGIN
    IF NEW.kind='tracee_event' AND NEW.data IS NOT NULL THEN
        SELECT event_id INTO target_runtime FROM public.runtime_events
        WHERE event_id=coalesce(NEW.runtime_event_id,NEW.data->>'forensicGroup',(NEW.data->'id')::text)
        AND (data=NEW.data OR event_id=NEW.data->>'forensicGroup');
        IF FOUND THEN
            NEW.runtime_event_id:=target_runtime;
            NEW.data:=NULL;
        END IF;
    ELSIF NEW.kind='audit_event' AND NEW.data IS NOT NULL THEN
        SELECT id INTO target_audit FROM public.audit_events
        WHERE event_id=NEW.data->>'id' AND data=NEW.data;
        IF FOUND THEN
            NEW.audit_event_id:=target_audit;
            NEW.data:=NULL;
        END IF;
    END IF;
    RETURN NEW;
END $$;
