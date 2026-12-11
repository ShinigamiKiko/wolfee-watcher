"""Feed the existing hub database from committed k8s-test result rows."""
import json
import subprocess

from install import APP, NS, kubectl


# Live component queries and raw Tracee records are served by the federated
# endpoint. These are the result tables the hub reads directly.
TABLES = {
    "alerts": ("id", "ts source det_type rule_id rule_name severity namespace target syscall detail fingerprint data delivered_at"),
    "audit_events": ("id", "ts user kind ns resource data"),
    "anomaly_events": ("id", "ts kind data silenced_at ext_id"),
    "audit_runs": ("id", "tool run_id status started_at done_at created_at data"),
    "kvisior_violations": ("id", "ts vtype rule_id rule_name sev namespace pod fingerprint data state state_expires_at state_changed_at last_seen"),
    "honeypot_events": ("namespace honeypot event_id", "ts data created_at"),
    "image_histories": ("image", "updated_at data"),
    "image_scans": ("image", "scanned_at updated_at data"),
    "scanner_state": ("key", "updated_at data"),
    "snapshot_cache": ("key", "data etag updated_at"),
}


def quoted(col):
    return '"' + col + '"'


def source_sql():
    sql = """
    BEGIN;
    CREATE SCHEMA IF NOT EXISTS edge_export;
    CREATE SEQUENCE IF NOT EXISTS edge_export.revision;
    CREATE TABLE IF NOT EXISTS edge_export.pending (
      kind text, identity jsonb, revision bigint NOT NULL DEFAULT nextval('edge_export.revision'),
      data jsonb NOT NULL, PRIMARY KEY(kind,identity));
    CREATE INDEX IF NOT EXISTS edge_export_batch ON edge_export.pending(revision);
    CREATE TABLE IF NOT EXISTS edge_export.seeded(kind text PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS edge_export.policy_cutover (
      singleton boolean PRIMARY KEY CHECK(singleton), revision bigint NOT NULL);
    INSERT INTO edge_export.policy_cutover VALUES(true,nextval('edge_export.revision')) ON CONFLICT DO NOTHING;
    CREATE TABLE IF NOT EXISTS edge_export.selected_identity (
      kind text NOT NULL, identity jsonb NOT NULL, PRIMARY KEY(kind,identity));
    GRANT SELECT ON edge_export.policy_cutover TO ww_ui;
    GRANT USAGE ON SCHEMA edge_export TO ww_ui;
    GRANT SELECT, DELETE ON edge_export.pending TO ww_ui;
    DROP TRIGGER IF EXISTS edge_export_result ON public.forensic_events;
    """
    for table, (key, _) in TABLES.items():
        def key_expr(record):
            return "jsonb_build_array(" + ",".join(record + "." + quoted(c) for c in key.split()) + ")"
        gate = ""
        if table in {"audit_events", "alerts", "anomaly_events", "kvisior_violations", "honeypot_events"}:
            gate = f"""
            IF TG_OP='DELETE' THEN
              DELETE FROM edge_export.selected_identity WHERE kind='{table}' AND identity={key_expr('OLD')};
              RETURN NULL;
            ELSIF TG_OP='INSERT' THEN
              INSERT INTO edge_export.selected_identity VALUES ('{table}',{key_expr('NEW')}) ON CONFLICT DO NOTHING;
            ELSIF NOT EXISTS (SELECT 1 FROM edge_export.selected_identity
                              WHERE kind='{table}' AND identity={key_expr('NEW')}) THEN
              RETURN NULL;
            END IF;
            """
        operations = "INSERT OR UPDATE OR DELETE" if gate else "INSERT OR UPDATE"
        sql += f"""
        CREATE OR REPLACE FUNCTION edge_export.enqueue_{table}() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
        BEGIN
          {gate}
          INSERT INTO edge_export.pending(kind,identity,data)
          VALUES ('{table}',{key_expr('NEW')},to_jsonb(NEW))
          ON CONFLICT(kind,identity) DO UPDATE SET data=excluded.data, revision=excluded.revision;
          RETURN NULL;
        END $$;
        CREATE OR REPLACE TRIGGER edge_export_result AFTER {operations} ON public.{table}
            FOR EACH ROW EXECUTE FUNCTION edge_export.enqueue_{table}();
        """
    sql += """
        CREATE OR REPLACE FUNCTION edge_export.enqueue_runtime_events() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
        BEGIN
          IF coalesce(NEW.data->>'namespace','') <> '' AND coalesce(NEW.data->>'pod','') <> '' THEN
            INSERT INTO edge_export.pending(kind,identity,data)
            -- AFTER INSERT may run after nested group updates from later rows
            -- of a multi-row INSERT. Export the row's final visible count.
            SELECT 'binary_exec_events',jsonb_build_array(r.event_id),
                   jsonb_build_object('event_id',r.event_id,'ts',r.ts,'data',r.data)
            FROM public.runtime_events r WHERE r.event_id=NEW.event_id
            ON CONFLICT(kind,identity) DO UPDATE SET data=excluded.data, revision=excluded.revision;
          END IF;
          RETURN NULL;
        END $$;
        CREATE OR REPLACE TRIGGER edge_export_runtime_result AFTER INSERT OR UPDATE OF data ON public.runtime_events
            FOR EACH ROW EXECUTE FUNCTION edge_export.enqueue_runtime_events();
    """
    # Reapplying must not replace newer pending versions with an older snapshot.
    sql += "COMMIT; CREATE INDEX CONCURRENTLY IF NOT EXISTS edge_export_kind_revision ON edge_export.pending(kind, revision DESC);"
    for table, (key, _) in TABLES.items():
        # Pre-upgrade telemetry has no reliable evidence of policy selection.
        # New selected rows arrive through the trigger, regardless of seeding.
        if table in {"audit_events", "alerts", "anomaly_events", "kvisior_violations", "honeypot_events"}:
            continue
        keycols = ",".join("t." + quoted(c) for c in key.split())
        sql += f"""
        WITH first_seed AS (
          INSERT INTO edge_export.seeded VALUES ('{table}') ON CONFLICT DO NOTHING RETURNING kind
        )
        INSERT INTO edge_export.pending(kind,identity,data)
        SELECT '{table}',jsonb_build_array({keycols}),to_jsonb(t) FROM public.{table} t
        WHERE EXISTS (SELECT 1 FROM first_seed)
        ON CONFLICT(kind,identity) DO NOTHING;
        """
    sql += """
        WITH first_seed AS (
          INSERT INTO edge_export.seeded VALUES ('binary_exec_events') ON CONFLICT DO NOTHING RETURNING kind
        )
        INSERT INTO edge_export.pending(kind,identity,data)
        SELECT 'binary_exec_events',jsonb_build_array(t.event_id),jsonb_build_object('event_id',t.event_id,'ts',t.ts,'data',t.data) FROM public.runtime_events t
        WHERE t.ts > now() - interval '24 hours'
          AND (t.data->>'syscall' IN ('execve','execveat') OR t.event_id LIKE 'fg4:%')
          AND coalesce(t.data->>'namespace','') <> '' AND coalesce(t.data->>'pod','') <> ''
          AND EXISTS (SELECT 1 FROM first_seed)
        ON CONFLICT(kind,identity) DO NOTHING;
    """
    return sql


def destination_sql():
    sql = """
    BEGIN;
    CREATE SCHEMA IF NOT EXISTS edge_import;
    CREATE TABLE IF NOT EXISTS edge_import.receipts (
      kind text, identity jsonb, revision bigint NOT NULL, target_id bigint,
      PRIMARY KEY(kind,identity));
    CREATE OR REPLACE FUNCTION edge_import.receive(k text, identity_key jsonb, rev bigint, doc jsonb)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
    DECLARE dst_id bigint; previous bigint;
    BEGIN
      SELECT revision,target_id INTO previous,dst_id FROM edge_import.receipts
        WHERE kind=k AND identity=identity_key FOR UPDATE;
      IF previous >= rev THEN RETURN; END IF;
      IF k = 'forensic_events' THEN RETURN; END IF;
      CASE k
    """
    for table, (key, fields) in TABLES.items():
        columns = fields.split()
        payload = "doc"
        sql += f" WHEN '{table}' THEN\n"
        if key == "id":
            # An overlapping replay can also refer to a row previously written
            # by the native edge. Reuse the identity protected by its index.
            matched = {
                "anomaly_events": "ext_id=doc->>'ext_id'",
                "kvisior_violations": "fingerprint=nullif(doc->>'fingerprint','')",
            }
            if table in matched:
                sql += f" IF dst_id IS NULL THEN SELECT id INTO dst_id FROM public.{table} WHERE cluster_id='k8s-test' AND {matched[table]}; END IF;\n"
            sql += f" IF dst_id IS NULL THEN dst_id := nextval(pg_get_serial_sequence('public.{table}','id')); END IF;\n"
        if table == "audit_events":
            columns += ["event_uid", "name", "source_ip", "allowed", "origin"]
            payload += """ || jsonb_build_object('event_uid',coalesce(doc#>>'{data,id}',doc->>'event_id'),
                'name',doc#>>'{data,name}','source_ip',coalesce(doc#>>'{data,clientIP}',doc#>>'{data,sourceIPs,0}'),
                'allowed',doc#>'{data,allowed}','origin',case when doc#>>'{data,source}' IN ('apilog','audit-log') then 'apilog' else 'admission' end)"""
        keys = key.split()
        colnames = ",".join(quoted(c) for c in ["cluster_id"] + keys + columns)
        select = ["'k8s-test'"] + ["dst_id" if c == "id" else "r." + quoted(c) for c in keys + columns]
        conflict = keys if key == "id" else ["cluster_id"] + keys
        if table == "audit_events":
            conflict = ["id", "ts"]
        mutable = [c for c in columns if c not in conflict]
        assignments = ",".join(f"{quoted(c)}=excluded.{quoted(c)}" for c in mutable)
        update_filter = ""
        if table == "scanner_state":
            update_filter = "WHERE excluded.updated_at > scanner_state.updated_at"
        if table == "image_scans":
            update_filter = """WHERE (EXCLUDED.scanned_at >= image_scans.scanned_at
		        OR (image_scans.data->>'status' = 'error' AND EXCLUDED.data->>'status' = 'done'))
		   AND (COALESCE(image_scans.data->>'status','done') <> 'done'
		        OR COALESCE(EXCLUDED.data->>'status','done') = 'done')
		   AND (EXCLUDED.scanned_at, EXCLUDED.data) IS DISTINCT FROM (image_scans.scanned_at, image_scans.data)"""
        sql += f"""
          INSERT INTO public.{table} ({colnames})
          SELECT {','.join(select)} FROM jsonb_populate_record(NULL::public.{table},{payload}) r
          ON CONFLICT ({','.join(map(quoted, conflict))}) DO UPDATE SET {assignments}
          {update_filter};
        """
        if table == "audit_events":
            sql += """PERFORM pg_advisory_xact_lock_shared(hashtext('k8s-test'),floor(extract(epoch from (doc->>'ts')::timestamptz)/3600)::int);
              DELETE FROM public.audit_rollup_marks WHERE cluster_id='k8s-test' AND hour=date_trunc('hour',(doc->>'ts')::timestamptz);"""
    sql += """
      WHEN 'binary_exec_events' THEN
        INSERT INTO public.binary_exec_events
          (cluster_id,event_id,event_hash,ts,ns,pod,pod_uid,pod_ip,container,node,"binary",process,cmdline,data)
        SELECT 'k8s-test',doc->'data'->>'id',CASE WHEN doc->>'event_id' ~ '^fg[1234]:[0-9a-f]{64}$'
          AND doc->>'event_id'=doc#>>'{data,forensicGroup}' THEN doc->>'event_id'
          ELSE encode(sha256(convert_to((doc->'data')::text,'UTF8')),'hex') END,
          (doc->>'ts')::timestamptz,doc->'data'->>'namespace',doc->'data'->>'pod',
          coalesce(doc->'data'->>'podUID',doc->'data'->>'pod_uid',''),coalesce(doc->'data'->>'podIP',''),
          coalesce(doc->'data'->>'container',doc->'data'->>'containerId',''),coalesce(doc->'data'->>'node',''),
          coalesce(doc->'data'->>'execpath',''),coalesce(doc->'data'->>'process',''),coalesce(doc->'data'->>'cmdline',''),doc->'data'
        ON CONFLICT(cluster_id,event_hash) DO UPDATE SET data=excluded.data, id=greatest(binary_exec_events.id,excluded.id)
          WHERE excluded.event_hash ~ '^fg[1234]:[0-9a-f]{64}$'
            AND (excluded.data->>'repeatCount')::bigint > (binary_exec_events.data->>'repeatCount')::bigint;
      ELSE RAISE EXCEPTION 'Unsupported result table' USING ERRCODE='22023'; END CASE;
      INSERT INTO edge_import.receipts VALUES(k,identity_key,rev,dst_id)
      ON CONFLICT(kind,identity) DO UPDATE SET revision=excluded.revision,target_id=excluded.target_id;
    END $$;
    REVOKE ALL ON FUNCTION edge_import.receive(text,jsonb,bigint,jsonb) FROM PUBLIC;
    GRANT USAGE ON SCHEMA edge_import TO ww_ui;
    GRANT EXECUTE ON FUNCTION edge_import.receive(text,jsonb,bigint,jsonb) TO ww_ui;
    CREATE TABLE IF NOT EXISTS edge_import.quarantine (
      kind text NOT NULL, identity jsonb NOT NULL, revision bigint NOT NULL, data jsonb NOT NULL,
      error_code text NOT NULL, quarantined_at timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY(kind,identity,revision));
    CREATE OR REPLACE FUNCTION edge_import.receive_checked(k text, identity_key jsonb, rev bigint, doc jsonb)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
    BEGIN
      PERFORM edge_import.receive(k,identity_key,rev,doc);
    EXCEPTION WHEN data_exception OR not_null_violation OR unique_violation OR check_violation THEN
      INSERT INTO edge_import.quarantine(kind,identity,revision,data,error_code)
      VALUES(k,identity_key,rev,doc,SQLSTATE) ON CONFLICT DO NOTHING;
      IF FOUND THEN
        RAISE WARNING 'history_record_quarantined kind=% revision=% sqlstate=%',k,rev,SQLSTATE;
      END IF;
    END $$;
    REVOKE ALL ON FUNCTION edge_import.receive_checked(text,jsonb,bigint,jsonb) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION edge_import.receive_checked(text,jsonb,bigint,jsonb) TO ww_ui;
    COMMIT;
    """
    return sql


_RECENT_KINDS = {
    "alerts": 3, "audit_events": 40, "anomaly_events": 3, "audit_runs": 3,
    "forensic_events": 3, "kvisior_violations": 3, "honeypot_events": 3,
    "image_histories": 3, "image_scans": 3, "snapshot_cache": 3, "binary_exec_events": 8, "scanner_state": 3,
}
_RECENT_QUERIES = " UNION ALL ".join(
    f"(SELECT kind,identity,revision,data FROM edge_export.pending WHERE kind='{kind}' ORDER BY revision DESC LIMIT {limit})"
    for kind, limit in _RECENT_KINDS.items()
)
FAIR_BATCH_SQL = """WITH oldest AS MATERIALIZED (
 SELECT kind,identity,revision,data FROM edge_export.pending ORDER BY revision LIMIT 100
), binary_oldest AS MATERIALIZED (
 SELECT kind,identity,revision,data FROM edge_export.pending
 WHERE kind='binary_exec_events' ORDER BY revision LIMIT 100
), recent AS MATERIALIZED (
 __RECENT_QUERIES__
), batch AS (
SELECT kind,identity,revision,data FROM oldest
UNION ALL
SELECT b.kind,b.identity,b.revision,b.data FROM binary_oldest b
WHERE NOT EXISTS (SELECT 1 FROM oldest o WHERE o.kind=b.kind AND o.identity=b.identity)
UNION ALL
SELECT r.kind,r.identity,r.revision,r.data FROM recent r
WHERE NOT EXISTS (SELECT 1 FROM oldest o WHERE o.kind=r.kind AND o.identity=r.identity)
  AND NOT EXISTS (SELECT 1 FROM binary_oldest b WHERE b.kind=r.kind AND b.identity=r.identity)
 )
SELECT b.kind,b.identity,b.revision,
  CASE WHEN b.kind = 'forensic_events' THEN NULL
       WHEN b.revision > c.revision OR b.kind IN ('audit_runs','image_histories','image_scans','snapshot_cache','scanner_state')
        OR (b.kind='binary_exec_events' AND b.data#>>'{data,syscall}' IN ('execve','execveat'))
       THEN b.data END AS data
FROM batch b CROSS JOIN edge_export.policy_cutover c
""".replace("__RECENT_QUERIES__", _RECENT_QUERIES)

WORKER = r"""set -u
umask 077
batch=/work/batch
while :; do
  if ! psql "$KVISIOR_SOURCE_JOURNAL_DSN" -XqAt -v ON_ERROR_STOP=1 -c "COPY (__FAIR_BATCH_SQL__) TO STDOUT WITH CSV" > "$batch"; then
    echo "source database unavailable; retrying" >&2
    sleep 2
    continue
  fi
  if [ ! -s "$batch" ]; then sleep 15; continue; fi
  if ! psql "$POSTGRES_DSN" -Xq -v ON_ERROR_STOP=1 >/dev/null <<'DEST'
BEGIN;
SELECT pg_advisory_xact_lock(672143381);
CREATE TEMP TABLE incoming(kind text,identity jsonb,revision bigint,data jsonb) ON COMMIT DROP;
\copy incoming from '/work/batch' with csv
SELECT edge_import.receive_checked(kind,identity,revision,data) FROM incoming WHERE data IS NOT NULL ORDER BY revision;
COMMIT;
DEST
  then
    echo "destination database unavailable; retrying" >&2
    sleep 2
    continue
  fi
  if ! psql "$KVISIOR_SOURCE_JOURNAL_DSN" -Xq -v ON_ERROR_STOP=1 >/dev/null <<'ACK'
BEGIN;
CREATE TEMP TABLE incoming(kind text,identity jsonb,revision bigint,data jsonb) ON COMMIT DROP;
\copy incoming from '/work/batch' with csv
DELETE FROM edge_export.pending p USING incoming i WHERE p.kind=i.kind AND p.identity=i.identity AND p.revision=i.revision;
COMMIT;
ACK
  then
    echo "could not acknowledge delivered history; retrying" >&2
    sleep 2
  fi
done
""".replace("__FAIR_BATCH_SQL__", " ".join(FAIR_BATCH_SQL.split()))


def main():
    pg = ["psql", "-Xq", "-v", "ON_ERROR_STOP=1", "-U", "wolfee-watcher", "-d", "wolfee-watcher"]
    # Apply the destination first. The sender restarts safely after an ambiguous commit.
    for command, ddl in [
        (["podman", "exec", "-i", "wolfee-db-k8s-test_postgres_1", *pg, "-p", "5433"], destination_sql()),
        (["kubectl", "-n", NS, "exec", "-i", "postgres-0", "-c", "postgres", "--", *pg], source_sql()),
    ]:
        subprocess.run(command, input=ddl, text=True, check=True)
    edge = json.loads(kubectl("get", "deployment", APP, "-o", "json"))
    src = edge["spec"]["template"]["spec"]
    # Inject only the two database credentials used by this worker.
    env = [{"name": k, "valueFrom": {"secretKeyRef": {"name": APP, "key": k}}}
           for k in ["POSTGRES_DSN", "KVISIOR_SOURCE_JOURNAL_DSN"]]
    name = APP + "-history"
    labels = {"app.kubernetes.io/name": name}
    pod = {"automountServiceAccountToken": False, "securityContext": {"runAsNonRoot": True, "runAsUser": 65534},
           "volumes": [{"name": "work", "emptyDir": {}}, next(v for v in src["volumes"] if v["name"] == "ca")],
           "containers": [{"name": "history", "image": json.loads(kubectl("get", "statefulset", "postgres", "-o", "json"))["spec"]["template"]["spec"]["containers"][0]["image"],
             "command": ["sh", "-c", WORKER], "env": env,
             "volumeMounts": [{"name": "work", "mountPath": "/work"},
                              {"name": "ca", "mountPath": "/etc/wolfee-watcher/pg-ca", "readOnly": True}],
             "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
             "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"cpu": "200m", "memory": "96Mi"}}}]}
    manifest = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": NS},
                "spec": {"replicas": 1, "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": 0, "maxUnavailable": 1}}, "selector": {"matchLabels": labels},
                         "template": {"metadata": {"labels": labels}, "spec": pod}}}
    subprocess.run(["kubectl", "-n", NS, "apply", "-f", "-"], check=True, input=json.dumps(manifest), text=True)


if __name__ == "__main__":
    main()
