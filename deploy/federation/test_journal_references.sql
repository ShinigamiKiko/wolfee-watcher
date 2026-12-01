-- Run against isolated tables in a transaction and roll back afterwards.
INSERT INTO public.forensic_group_cutover VALUES (true, '2026-01-01')
ON CONFLICT (singleton) DO UPDATE SET starts_at = EXCLUDED.starts_at;
INSERT INTO public.runtime_events(event_id,ts,data)
VALUES ('"raw-1"',now(),'{"id":"raw-1","syscall":"openat"}');
INSERT INTO public.ui_event_journal(event_key,kind,data)
VALUES ('raw-key','tracee_event','{"id":"raw-1","syscall":"openat"}');
INSERT INTO public.audit_events(id,event_id,data)
VALUES (1,'audit-1','{"id":"audit-1","verb":"get"}');
INSERT INTO public.ui_event_journal(event_key,kind,data)
VALUES ('audit-key','audit_event','{"id":"audit-1","verb":"get"}');
-- Preserve standalone journal events and legacy records without a source.
INSERT INTO public.ui_event_journal(event_key,kind,data)
VALUES ('snapshot','sensor_snapshot','{"node":"n"}'),
       ('legacy','tracee_event','{"id":"missing"}');
CREATE TEMP TABLE executions AS
SELECT i, jsonb_build_object('id','exec-'||i,'ts','2026-02-01T00:00:01Z',
    'syscall','execve','namespace','test','pod','p','containerId','c','execpath','/bin/ls') AS data
FROM generate_series(1,2) i;
INSERT INTO public.runtime_events(event_id,ts,data)
SELECT (data->'id')::text,(data->>'ts')::timestamptz,data FROM executions WHERE i=1;
INSERT INTO public.ui_event_journal(event_key,kind,data)
SELECT 'exec-key-1','tracee_event',data FROM executions WHERE i=1;
CREATE TEMP TABLE cursor_before AS SELECT max(id) AS cursor FROM public.ui_event_stream;
INSERT INTO public.runtime_events(event_id,ts,data)
SELECT (data->'id')::text,(data->>'ts')::timestamptz,data FROM executions WHERE i=2;
INSERT INTO public.ui_event_journal(event_key,kind,data)
SELECT 'exec-key-2','tracee_event',data FROM executions WHERE i=2 ON CONFLICT(event_key) DO NOTHING;
DO $$
BEGIN
 IF (SELECT count(*) FROM public.ui_event_journal WHERE data IS NULL)<>3 THEN
   RAISE EXCEPTION 'payload duplicated'; END IF;
 IF EXISTS(SELECT 1 FROM public.ui_event_stream WHERE data IS NULL) THEN
   RAISE EXCEPTION 'reader lost payload'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.ui_event_stream,cursor_before WHERE id>cursor
   AND (data->>'repeatCount')::int=2) THEN RAISE EXCEPTION 'SSE update lost'; END IF;
END $$;
DELETE FROM public.runtime_events WHERE event_id='"raw-1"';
DELETE FROM public.audit_events WHERE id=1;
DO $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.ui_event_journal WHERE event_key IN ('raw-key','audit-key')) THEN
   RAISE EXCEPTION 'retention left dangling reference'; END IF;
END $$;
