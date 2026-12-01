-- Run in an isolated transaction after installing the triggers on test tables.
INSERT INTO public.forensic_group_cutover VALUES (true, '2026-01-01')
ON CONFLICT (singleton) DO UPDATE SET starts_at = EXCLUDED.starts_at;
UPDATE public.forensic_binary_key_cutover SET starts_at='2026-01-01';
CREATE TEMP TABLE sample AS
SELECT i::text AS event_id, t AS ts, jsonb_build_object(
    'id',i::text,'ts',t,'pid',i,'namespace','test','pod','p','containerId','c',
    'syscall','execve','execpath','/bin/ls','cmdline','ls',
    'source',jsonb_build_object('timestamp',i,'hostProcessId',i,'returnValue',0)) AS data
FROM generate_series(1,126) i
CROSS JOIN LATERAL (SELECT '2026-02-01 00:00:01+00'::timestamptz
  + CASE WHEN i=126 THEN interval '5 minutes' ELSE interval '0' END AS t) s;
INSERT INTO public.runtime_events(event_id,ts,data) SELECT * FROM sample
ON CONFLICT(event_id) DO NOTHING;
INSERT INTO public.ui_event_journal(event_key,kind,data)
SELECT event_id,'tracee_event',data FROM sample ON CONFLICT(event_key) DO NOTHING;
INSERT INTO public.runtime_events(event_id,ts,data) SELECT * FROM sample ON CONFLICT(event_id) DO NOTHING;
SET CONSTRAINTS ALL IMMEDIATE;
DO $$
BEGIN
    IF (SELECT array_agg((data->>'repeatCount')::int ORDER BY ts) FROM public.runtime_events)
        IS DISTINCT FROM ARRAY[125,1] THEN RAISE EXCEPTION 'wrong groups after replay'; END IF;
    IF (SELECT count(*) FROM public.ui_event_journal) <> 2 THEN RAISE EXCEPTION 'journal duplicated'; END IF;
    IF EXISTS (SELECT 1 FROM public.runtime_events r JOIN public.ui_event_stream j
        ON j.event_key=r.event_id WHERE j.data->'repeatCount' IS DISTINCT FROM r.data->'repeatCount')
        THEN RAISE EXCEPTION 'journal count mismatch'; END IF;
END $$;
CREATE TEMP TABLE sse_reader AS SELECT max(id) AS cursor FROM public.ui_event_journal;
INSERT INTO public.runtime_events(event_id,ts,data)
SELECT 'next-execution',ts,data || '{"id":"next-execution","pid":1001}' FROM sample WHERE event_id='1';
DO $$
BEGIN
    IF (SELECT count(*) FROM public.ui_event_stream j, sse_reader s WHERE j.id>s.cursor
        AND (j.data->>'repeatCount')::int=126) <> 1 THEN RAISE EXCEPTION 'missing SSE group update'; END IF;
    IF (SELECT count(*) FROM public.ui_event_journal) <> 2 THEN RAISE EXCEPTION 'duplicate group'; END IF;
END $$;
