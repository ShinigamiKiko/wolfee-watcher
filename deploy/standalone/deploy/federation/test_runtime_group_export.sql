-- Run after installing the runtime grouping and federation triggers.
BEGIN;
SET LOCAL statement_timeout = '10s';
CREATE TEMP TABLE export_probe ON COMMIT DROP AS
SELECT greatest(date_bin('5 minutes',now(),'epoch'::timestamptz),starts_at) + interval '1 second' AS ts,
       'export-count-'||txid_current() AS cid
FROM public.forensic_runtime_cutover WHERE singleton;
INSERT INTO public.runtime_events(event_id,ts,data)
SELECT cid||'-'||i,ts,jsonb_build_object(
    'ts',ts,'namespace','probe','pod','probe','containerId',cid,
    'syscall','execve','process','echo','cmdline','echo verify','pid',i)
FROM export_probe CROSS JOIN generate_series(1,12) AS i;

DO $$
DECLARE source_count int; export_count int;
BEGIN
    SELECT (r.data->>'repeatCount')::int,(p.data#>>'{data,repeatCount}')::int
    INTO STRICT source_count,export_count
    FROM public.runtime_events r
    JOIN edge_export.pending p ON p.kind='binary_exec_events' AND p.identity=jsonb_build_array(r.event_id)
    JOIN export_probe t ON r.ts=t.ts AND r.data->>'containerId'=t.cid;
    IF source_count IS DISTINCT FROM 12 OR export_count IS DISTINCT FROM source_count THEN
        RAISE EXCEPTION 'stored %, exported %',source_count,export_count;
    END IF;
END $$;
ROLLBACK;
