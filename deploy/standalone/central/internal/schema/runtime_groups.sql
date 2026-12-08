-- Install after runtime_events and ui_event_journal exist. The cutover is
-- aligned to event time so a retry of a pre-migration record stays unchanged.
CREATE TABLE IF NOT EXISTS public.forensic_group_cutover (
    singleton boolean PRIMARY KEY CHECK (singleton), starts_at timestamptz NOT NULL
);
INSERT INTO public.forensic_group_cutover VALUES
    (true, date_bin(interval '5 minutes', now(), 'epoch'::timestamptz) + interval '5 minutes')
ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS public.forensic_binary_key_cutover (
    singleton boolean PRIMARY KEY CHECK (singleton), starts_at timestamptz NOT NULL
);
INSERT INTO public.forensic_binary_key_cutover VALUES
    (true,date_bin(interval '5 minutes',now(),'epoch'::timestamptz)+interval '5 minutes')
ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS public.forensic_runtime_cutover (
    singleton boolean PRIMARY KEY CHECK (singleton), starts_at timestamptz NOT NULL
);
INSERT INTO public.forensic_runtime_cutover VALUES
    (true,date_bin(interval '5 minutes',now(),'epoch'::timestamptz)+interval '5 minutes')
ON CONFLICT DO NOTHING;

-- Keep replay receipts on the group row and out of its exported event payload.
ALTER TABLE public.runtime_events ADD COLUMN IF NOT EXISTS seen_receipts jsonb;

CREATE TABLE IF NOT EXISTS public.forensic_group_members (
    event_id text PRIMARY KEY,
    group_id text NOT NULL REFERENCES public.runtime_events(event_id)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX IF NOT EXISTS forensic_group_members_parent ON public.forensic_group_members(group_id);

CREATE OR REPLACE FUNCTION public.forensic_group_key(payload jsonb, happened timestamptz)
RETURNS text LANGUAGE sql STABLE STRICT SET search_path = pg_catalog AS $$
    SELECT CASE WHEN happened >= (SELECT starts_at FROM public.forensic_runtime_cutover WHERE singleton) THEN
        CASE WHEN nullif(payload->>'syscall','') IS NOT NULL AND nullif(payload->>'ts','') IS NOT NULL
                  AND coalesce(nullif(payload->>'containerId',''),nullif(payload->>'container_id','')) IS NOT NULL
        THEN 'fg4:' || encode(sha256(
            convert_to(floor(extract(epoch from happened)/300)::bigint::text,'UTF8') || decode('00','hex') ||
            convert_to(payload->>'syscall','UTF8') || decode('00','hex') ||
            convert_to(coalesce(nullif(payload->>'cmdline',''),payload->>'execpath',''),'UTF8') || decode('00','hex') ||
            convert_to(coalesce(payload->>'process',''),'UTF8') || decode('00','hex') ||
            convert_to(coalesce(nullif(payload->>'containerId',''),payload->>'container_id'),'UTF8')
        ),'hex') END
    ELSE (
    SELECT CASE WHEN happened >= (SELECT starts_at FROM public.forensic_binary_key_cutover WHERE singleton)
    THEN CASE WHEN nullif(payload->>'containerId','') IS NOT NULL THEN
      'fg3:' || encode(sha256(convert_to(jsonb_build_array(
        floor(extract(epoch from happened)/300),
        payload->>'execpath',payload->>'cmdline',
        payload#>'{args,argv}',payload->>'process',payload->>'containerId'
      )::text,'UTF8')),'hex') END
    ELSE 'fg2:' || encode(sha256(convert_to(jsonb_build_array(
        floor(extract(epoch from happened)/300),
        payload->>'cmdline',
        coalesce(payload->'args', '{}'::jsonb),
        payload->>'process',
        coalesce(nullif(payload->>'containerId',''), nullif(payload->>'podUID',''))
    )::text,'UTF8')),'hex') END
    WHERE payload->>'syscall' IN ('execve','execveat')
      AND nullif(payload->>'pod','') IS NOT NULL
      AND nullif(payload->>'namespace','') IS NOT NULL
      AND (nullif(payload->>'containerId','') IS NOT NULL OR nullif(payload->>'podUID','') IS NOT NULL)
      AND happened >= (SELECT starts_at FROM public.forensic_group_cutover WHERE singleton)
    ) END
$$;

CREATE OR REPLACE FUNCTION public.group_runtime_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE group_key text; receipt text;
BEGIN
    group_key := public.forensic_group_key(NEW.data, NEW.ts);
    IF group_key IS NULL THEN RETURN NEW; END IF;
    PERFORM pg_advisory_xact_lock(874120901);
    PERFORM pg_advisory_xact_lock(hashtextextended(group_key, 1));
    IF left(group_key,4) = 'fg4:' THEN
        receipt := encode(sha256(convert_to(NEW.event_id,'UTF8')),'hex');
        UPDATE public.runtime_events SET
            seen_receipts = seen_receipts || jsonb_build_object(receipt,true),
            data = jsonb_set(data,'{repeatCount}',to_jsonb((data->>'repeatCount')::bigint+1))
        WHERE event_id=group_key AND NOT (seen_receipts ? receipt);
        IF NOT FOUND THEN
            IF EXISTS (SELECT FROM public.runtime_events WHERE event_id=group_key) THEN RETURN NULL; END IF;
            NEW.seen_receipts := jsonb_build_object(receipt,true);
        END IF;
    ELSE
        INSERT INTO public.forensic_group_members(event_id, group_id) VALUES (NEW.event_id, group_key)
            ON CONFLICT (event_id) DO NOTHING;
        IF NOT FOUND THEN RETURN NULL; END IF;
        UPDATE public.runtime_events SET data = jsonb_set(data, '{repeatCount}',
            to_jsonb((data->>'repeatCount')::bigint + 1)) WHERE event_id = group_key;
    END IF;
    IF FOUND THEN
        -- Move the existing group past readers' last SSE cursor. The journal
        -- writer lock serializes cursor allocation with transaction commit.
        UPDATE public.ui_event_journal j SET data = r.data,
            id = nextval(pg_get_serial_sequence('public.ui_event_journal','id'))
        FROM public.runtime_events r
        WHERE j.event_key = group_key AND r.event_id = group_key;
        RETURN NULL;
    END IF;
    NEW.event_id := group_key;
    NEW.data := NEW.data || jsonb_build_object('forensicGroup',group_key,'repeatCount',1);
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER group_runtime_before_insert BEFORE INSERT ON public.runtime_events
FOR EACH ROW EXECUTE FUNCTION public.group_runtime_insert();

CREATE OR REPLACE FUNCTION public.group_tracee_journal_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE group_key text; group_data jsonb;
BEGIN
    IF NEW.kind = 'tracee_event' AND nullif(NEW.data->>'syscall','') IS NOT NULL AND jsonb_typeof(NEW.data->'ts')='string' THEN
        group_key := public.forensic_group_key(NEW.data, regexp_replace(NEW.data->>'ts','(\.[0-9]{6})[0-9]+','\1')::timestamptz);
        IF group_key IS NOT NULL THEN
            NEW.event_key := group_key;
            SELECT data INTO group_data FROM public.runtime_events WHERE event_id = group_key;
            NEW.data := coalesce(group_data, NEW.data || jsonb_build_object('forensicGroup',group_key,'repeatCount',1));
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER group_tracee_journal_before_insert BEFORE INSERT ON public.ui_event_journal
FOR EACH ROW EXECUTE FUNCTION public.group_tracee_journal_insert();
