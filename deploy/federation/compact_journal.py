"""Enable references after reader rollout, then compact matching journal rows."""
from pathlib import Path
import subprocess
import time

NS = "wolfee-watcher"
PSQL = ["kubectl", "-n", NS, "exec", "-i", "postgres-0", "-c", "postgres",
        "--", "psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-U", NS, "-d", NS]


def sql(statement):
    return subprocess.check_output(
        PSQL, input="SET jit=off; SET work_mem='8MB';" + statement, text=True
    ).strip()


def main():
    # Operators must roll out both kvisior-ui and kvisior-edge readers first.
    for deployment in ("kvisior-ui", "kvisior-edge"):
        subprocess.run(["kubectl", "-n", NS, "rollout", "status",
                        "deployment/" + deployment, "--timeout=180s"], check=True)
    enable = Path(__file__).parents[2] / "central/internal/schema/journal_references_enable.sql"
    sql("BEGIN;" + enable.read_text() + """
        INSERT INTO schema_migrations(version) VALUES ('0014-journal-references')
        ON CONFLICT DO NOTHING; COMMIT;""")
    cursor = 0
    scanned = 0
    while True:
        result = sql(f"""
            WITH batch AS MATERIALIZED (
                SELECT id,kind,data FROM ui_event_journal WHERE id>{cursor}
                  AND kind IN ('tracee_event','audit_event') AND data IS NOT NULL
                ORDER BY id LIMIT 10000
            ), targets AS MATERIALIZED (
                SELECT b.id,r.event_id,a.id AS audit_id FROM batch b
                LEFT JOIN LATERAL (
                    SELECT event_id FROM runtime_events
                    WHERE b.kind='tracee_event'
                      AND event_id=coalesce(b.data->>'forensicGroup',(b.data->'id')::text)
                      AND (data=b.data OR event_id=b.data->>'forensicGroup') OFFSET 0
                ) r ON true
                LEFT JOIN LATERAL (
                    SELECT id FROM audit_events WHERE b.kind='audit_event'
                      AND event_id=b.data->>'id' AND data=b.data OFFSET 0
                ) a ON true
            ), changed AS (
                UPDATE ui_event_journal j SET data=NULL,
                    runtime_event_id=t.event_id,audit_event_id=t.audit_id
                FROM targets t WHERE j.id=t.id
                  AND (t.event_id IS NOT NULL OR t.audit_id IS NOT NULL) RETURNING j.id
            )
            SELECT coalesce(max(id),0),count(*) FROM batch;""")
        last, count = map(int, result.split("|"))
        if count == 0:
            break
        cursor = last
        scanned += count
        if scanned % 100000 == 0:
            print(f"Processed {scanned} journal records", flush=True)
        time.sleep(0.02)
    print(f"Processed {scanned} journal records", flush=True)
    print(sql("""SELECT kind,count(*),count(data),count(runtime_event_id),count(audit_event_id)
        FROM ui_event_journal GROUP BY kind ORDER BY kind;"""))


if __name__ == "__main__":
    main()
