-- One transaction (one migration statement), including the initial backfill.
LOCK TABLE public.runtime_events IN SHARE ROW EXCLUSIVE MODE;
CREATE TABLE IF NOT EXISTS public.forensic_pod_hourly (
 hour timestamptz NOT NULL, namespace text NOT NULL, pod text NOT NULL,
 pod_uid text NOT NULL, total bigint NOT NULL, exec_cnt bigint NOT NULL,
 PRIMARY KEY (hour,namespace,pod,pod_uid)
);
CREATE OR REPLACE FUNCTION public.update_forensic_hourly() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  INSERT INTO public.forensic_pod_hourly
  SELECT date_trunc('hour',ts,'UTC'),namespace,pod,coalesce(pod_uid,''),count(*),
         count(*) FILTER (WHERE syscall IN ('execve','execveat'))
  FROM changes WHERE namespace<>'' AND pod<>'' AND ts>=now()-interval '48 hours'
  GROUP BY 1,2,3,4 ORDER BY 1,2,3,4
  ON CONFLICT(hour,namespace,pod,pod_uid) DO UPDATE SET
   total=forensic_pod_hourly.total+excluded.total, exec_cnt=forensic_pod_hourly.exec_cnt+excluded.exec_cnt;
 ELSE
  UPDATE public.forensic_pod_hourly h SET total=h.total-c.n,exec_cnt=h.exec_cnt-c.e
  FROM (SELECT date_trunc('hour',ts,'UTC') AS hour,namespace,pod,coalesce(pod_uid,'') AS uid,
         count(*) AS n,count(*) FILTER (WHERE syscall IN ('execve','execveat')) AS e
        FROM changes GROUP BY 1,2,3,4) c
  WHERE (h.hour,h.namespace,h.pod,h.pod_uid)=(c.hour,c.namespace,c.pod,c.uid);
 END IF;
 RETURN NULL;
END $$;
DO $$
BEGIN
 IF NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid='public.runtime_events'::regclass AND tgname='forensic_hourly_insert') THEN
  INSERT INTO public.forensic_pod_hourly
  SELECT date_trunc('hour',ts,'UTC'),namespace,pod,coalesce(pod_uid,''),count(*),
         count(*) FILTER (WHERE syscall IN ('execve','execveat'))
  FROM public.runtime_events WHERE namespace<>'' AND pod<>'' AND ts>=date_trunc('hour',now()-interval '48 hours','UTC')
  GROUP BY 1,2,3,4;
  CREATE TRIGGER forensic_hourly_insert AFTER INSERT ON public.runtime_events
  REFERENCING NEW TABLE AS changes FOR EACH STATEMENT EXECUTE FUNCTION public.update_forensic_hourly();
  CREATE TRIGGER forensic_hourly_delete AFTER DELETE ON public.runtime_events
  REFERENCING OLD TABLE AS changes FOR EACH STATEMENT EXECUTE FUNCTION public.update_forensic_hourly();
 END IF;
END $$;
