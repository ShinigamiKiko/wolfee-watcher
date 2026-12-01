BEGIN;
INSERT INTO public.forensic_group_cutover VALUES (true, '2026-01-01')
ON CONFLICT (singleton) DO UPDATE SET starts_at = EXCLUDED.starts_at;

UPDATE public.forensic_binary_key_cutover SET starts_at='2026-01-01';
CREATE TEMP TABLE window_cases AS
WITH base AS (
    SELECT jsonb_build_object(
        'id','one','syscall','execve','cmdline','ls -la',
        'args',jsonb_build_object('pathname','/bin/ls'),
        'process','ls','containerId','container-a',
        'namespace','test','pod','p','podUID','uid-a'
    ) AS payload
)
SELECT
    public.forensic_group_key(payload, '2026-02-01 00:02:59Z') AS before_three_minutes,
    public.forensic_group_key(payload, '2026-02-01 00:03:00Z') AS same_five_minute_window,
    public.forensic_group_key(payload, '2026-02-01 00:04:59Z') AS before_five_minutes,
    public.forensic_group_key(payload, '2026-02-01 00:05:00Z') AS next_five_minute_window
FROM base;

DO $$
DECLARE c record;
BEGIN
    SELECT * INTO c FROM window_cases;
    IF c.before_three_minutes IS DISTINCT FROM c.same_five_minute_window THEN
        RAISE EXCEPTION 'three-minute boundary split a five-minute group';
    END IF;
    IF c.before_three_minutes IS DISTINCT FROM c.before_five_minutes THEN
        RAISE EXCEPTION 'events inside five minutes were split';
    END IF;
    IF c.before_five_minutes IS NOT DISTINCT FROM c.next_five_minute_window THEN
        RAISE EXCEPTION 'events across the five-minute boundary were merged';
    END IF;
END $$;

CREATE TEMP TABLE field_cases AS
WITH base AS (
    SELECT jsonb_build_object(
        'id','one','syscall','execve','cmdline','ls -la',
        'args',jsonb_build_object('pathname','/bin/ls'),
        'process','ls','containerId','container-a',
        'namespace','test','pod','p','podUID','uid-a','pid',1,'execpath','/bin/ls'
    ) AS payload
)
SELECT
    public.forensic_group_key(payload, '2026-02-01 00:00:00Z') AS base_key,
    public.forensic_group_key(payload || '{"pid":999}', '2026-02-01 00:00:00Z') AS changed_pid,
    public.forensic_group_key(payload || '{"execpath":"/other/path"}', '2026-02-01 00:00:00Z') AS changed_path,
    public.forensic_group_key(payload || '{"cmdline":"ls /etc"}', '2026-02-01 00:00:00Z') AS changed_cmdline,
    public.forensic_group_key(jsonb_set(payload,'{args}','{"argv":["ls","-l","-a"]}'), '2026-02-01 00:00:00Z') AS changed_args,
    public.forensic_group_key(payload || '{"process":"other"}', '2026-02-01 00:00:00Z') AS changed_process,
    public.forensic_group_key(payload || '{"containerId":"container-b"}', '2026-02-01 00:00:00Z') AS changed_container
FROM base;

DO $$
DECLARE c record;
BEGIN
    SELECT * INTO c FROM field_cases;
    IF c.base_key IS NULL THEN
        RAISE EXCEPTION 'binary exec did not produce a group';
    END IF;
    IF c.base_key IS DISTINCT FROM c.changed_pid THEN
        RAISE EXCEPTION 'PID changed the group';
    END IF;
    IF c.base_key IS NOT DISTINCT FROM c.changed_path THEN
        RAISE EXCEPTION 'binary path did not change the group';
    END IF;
    IF c.base_key IS NOT DISTINCT FROM c.changed_cmdline THEN
        RAISE EXCEPTION 'cmdline did not change the group';
    END IF;
    IF c.base_key IS NOT DISTINCT FROM c.changed_args THEN
        RAISE EXCEPTION 'args did not change the group';
    END IF;
    IF c.base_key IS NOT DISTINCT FROM c.changed_process THEN
        RAISE EXCEPTION 'process did not change the group';
    END IF;
    IF c.base_key IS NOT DISTINCT FROM c.changed_container THEN
        RAISE EXCEPTION 'container ID did not change the group';
    END IF;
END $$;

DO $$
DECLARE b jsonb := '{"syscall":"execve","namespace":"test","pod":"p","execpath":"/bin/x","cmdline":"x a b","args":{"argv":["x","a b"],"envp":["A=1"]},"process":"x","containerId":"c"}';
DECLARE k text;
BEGIN
 k:=public.forensic_group_key(b,'2026-02-01');
 IF k IS DISTINCT FROM public.forensic_group_key(
     jsonb_set(b,'{args,envp}','["A=2"]') || '{"pid":999,"source":{"hostProcessId":999}}','2026-02-01')
 THEN RAISE EXCEPTION 'PID or environment split group'; END IF;
 IF k IS NOT DISTINCT FROM public.forensic_group_key(
     jsonb_set(b,'{args,argv}','["x","a","b"]'),'2026-02-01')
 THEN RAISE EXCEPTION 'argument boundaries lost'; END IF;
 IF public.forensic_group_key(b-'containerId','2026-02-01') IS NOT NULL
 THEN RAISE EXCEPTION 'missing container grouped'; END IF;
END $$;

ROLLBACK;
