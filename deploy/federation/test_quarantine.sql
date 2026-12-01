-- Run inside a transaction against the destination schema, then roll back.
CREATE TEMP TABLE quarantine_fixture AS
SELECT i, 'delivery-review-' || txid_current() || '-' || i AS key
FROM generate_series(1,3) i;
ALTER TABLE quarantine_fixture ADD COLUMN doc jsonb;
UPDATE quarantine_fixture SET doc=jsonb_build_object(
    'event_id',key,'ts',CASE WHEN i=2 THEN 'invalid' ELSE now()::text END,
    'data',jsonb_build_object('id',key,'namespace','test','pod','delivery-review','execpath','/bin/ls'));
SELECT edge_import.receive_checked('binary_exec_events',to_jsonb(key),i,doc) FROM quarantine_fixture ORDER BY i;
SELECT edge_import.receive_checked('binary_exec_events',to_jsonb(key),i,doc) FROM quarantine_fixture ORDER BY i;
DO $$
BEGIN
  IF (SELECT count(*) FROM public.binary_exec_events b JOIN quarantine_fixture f
      ON b.event_id=f.key WHERE f.i IN (1,3)) <> 2 THEN RAISE EXCEPTION 'healthy neighbours missing'; END IF;
  IF (SELECT count(*) FROM edge_import.quarantine q JOIN quarantine_fixture f ON q.identity=to_jsonb(f.key)
      WHERE f.i=2 AND q.data=f.doc AND q.error_code='22007') <> 1 THEN RAISE EXCEPTION 'bad quarantine'; END IF;
END $$;
-- Inject a retryable error only into inserts made by this test transaction.
CREATE FUNCTION pg_temp.fail_history_test() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE serialization_failure; END $$;
CREATE TRIGGER fail_history_test BEFORE INSERT ON public.binary_exec_events
FOR EACH ROW EXECUTE FUNCTION pg_temp.fail_history_test();
DO $$
BEGIN
  BEGIN
    PERFORM edge_import.receive_checked('binary_exec_events',to_jsonb(key),10,doc) FROM quarantine_fixture WHERE i=1;
    RAISE EXCEPTION 'retryable error was swallowed';
  EXCEPTION WHEN serialization_failure THEN NULL; END;
  IF EXISTS (SELECT 1 FROM edge_import.quarantine q JOIN quarantine_fixture f ON q.identity=to_jsonb(f.key)
      WHERE q.revision=10) THEN RAISE EXCEPTION 'transient error quarantined'; END IF;
END $$;
