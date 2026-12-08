-- Run in an isolated transaction after installing the triggers on test tables.
INSERT INTO public.forensic_group_cutover VALUES (true, '2026-01-01')
ON CONFLICT (singleton) DO UPDATE SET starts_at = EXCLUDED.starts_at;
UPDATE public.forensic_binary_key_cutover SET starts_at='2026-01-01';
UPDATE public.forensic_runtime_cutover SET starts_at='2026-12-08T09:40:00+03:00';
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

-- Switch only the new scenarios to the four-field key; the older checks above
-- also exercise replay into the pre-cutover layout.
UPDATE public.forensic_runtime_cutover SET starts_at='2026-12-08T09:40:00+03:00';
CREATE TEMP TABLE opens AS
SELECT i::text AS receipt,
       '2026-12-08 09:41:32+03'::timestamptz + i*interval '1 second' AS ts,
       jsonb_build_object('id','open-'||i,'syscall','openat','containerId','container-1',
         'process','reports-control','cmdline','/var/run/secrets/kubernetes.io/serviceaccount/token',
         'pid',i,'args',jsonb_build_object('flags',i),'ts','2026-12-08 09:41:32+03'::timestamptz + i*interval '1 second') AS data
FROM generate_series(1,9) i;
INSERT INTO public.runtime_events(event_id,ts,data) SELECT 'open-'||receipt,ts,data FROM opens;
INSERT INTO public.ui_event_journal(event_key,kind,data)
SELECT 'open-'||receipt,'tracee_event',data FROM opens ON CONFLICT(event_key) DO NOTHING;
INSERT INTO public.runtime_events(event_id,ts,data) SELECT 'open-'||receipt,ts,data FROM opens;
DO $$
DECLARE g text := 'fg4:80ba6965dfb1cdca006d797100976b81206a2b93a9c1fd206c9cfe98a6a6d433'; base jsonb; at_time timestamptz;
BEGIN
 SELECT data,ts INTO STRICT base,at_time FROM opens WHERE receipt='1';
 IF NOT EXISTS (SELECT FROM public.runtime_events WHERE event_id=g AND data->>'repeatCount'='9')
 OR (SELECT count(*) FROM public.runtime_events WHERE data->>'syscall'='openat') <> 1
 OR EXISTS (SELECT FROM public.forensic_group_members WHERE group_id=g)
 OR (SELECT count(*) FROM public.ui_event_stream WHERE data->>'syscall'='openat') <> 1
 OR NOT EXISTS (SELECT FROM public.ui_event_stream WHERE event_key=g AND data->>'repeatCount'='9')
 THEN RAISE EXCEPTION 'expected one openat group, count nine, no per-delivery rows'; END IF;
 IF (SELECT count(DISTINCT public.forensic_group_key(base||patch,at_time)) FROM
     (VALUES ('{}'::jsonb),('{"syscall":"openat2"}'),('{"cmdline":"another"}'),
             ('{"process":"another"}'),('{"containerId":"another"}')) p(patch)) <> 5
 OR public.forensic_group_key(base,at_time + interval '5 minutes')=g
 OR public.forensic_group_key(base-'containerId',at_time) IS NOT NULL THEN
   RAISE EXCEPTION 'incorrect group boundaries'; END IF;
END $$;

-- Names are data, including syscalls introduced after the UI catalog shipped.
CREATE TEMP TABLE syscall_matrix AS
SELECT name, i, ts, jsonb_build_object('id',name||i, 'ts',ts,'syscall',name,
    'cmdline','same','process','same','containerId','matrix','pid',i) AS data
FROM unnest(ARRAY['execve','execveat','connect','socket','read','write','mount','future_syscall']) name
CROSS JOIN generate_series(1,2) i
CROSS JOIN (VALUES ('2026-12-08T09:44:59.999999Z'::timestamptz)) t(ts);
INSERT INTO public.runtime_events(event_id,ts,data) SELECT name||i,ts,data FROM syscall_matrix;
INSERT INTO public.ui_event_journal(event_key,kind,data)
SELECT name||i,'tracee_event',data FROM syscall_matrix ON CONFLICT(event_key) DO NOTHING;
DO $$
BEGIN
 IF (SELECT count(*) FROM public.runtime_events WHERE data->>'containerId'='matrix') <> 8 OR
    (SELECT count(*) FROM public.ui_event_stream WHERE data->>'containerId'='matrix' AND data->>'repeatCount'='2') <> 8
 THEN RAISE EXCEPTION 'expected one row per syscall in storage and journal'; END IF;
END $$;
