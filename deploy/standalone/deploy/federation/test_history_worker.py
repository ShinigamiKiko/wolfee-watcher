import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from history import WORKER, FAIR_BATCH_SQL, destination_sql, source_sql


class HistoryRetryTest(unittest.TestCase):
    def test_history_import_and_recent_selection_configuration(self):
        sql = destination_sql()
        self.assertNotIn("WHEN 'forensic_events' THEN", sql)
        self.assertIn("WHEN b.kind = 'forensic_events' THEN NULL", FAIR_BATCH_SQL)
        self.assertNotIn("(doc->>'snapped_at')::timestamptz", sql)
        self.assertIn("IN ('apilog','audit-log')", sql)
        self.assertIn("ORDER BY revision LIMIT 100", FAIR_BATCH_SQL)
        self.assertIn("kind='audit_events' ORDER BY revision DESC LIMIT 40", FAIR_BATCH_SQL)
        self.assertIn("WHERE NOT EXISTS", FAIR_BATCH_SQL)
        self.assertIn("WHEN 'binary_exec_events' THEN", sql)
        self.assertIn("ON CONFLICT(cluster_id,event_hash) DO UPDATE", sql)
        self.assertIn("edge_export_runtime_result", source_sql())

    def test_retries_database_and_acknowledgement_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stub = root / "psql"
            stub.write_text("""#!/usr/bin/env python3
import os, pathlib, sys
root = pathlib.Path(os.environ["TEST_STATE"])
args = sys.argv[1:]
if "-c" in args:
    stage = "source"
elif args[0] == "dest":
    stage = "dest"
else:
    stage = "ack"
counter = root / stage
count = int(counter.read_text()) if counter.exists() else 0
counter.write_text(str(count + 1))
if stage == "source" and (root / "complete").exists():
    sys.exit(0)
if count == 0:
    sys.exit(1)
if stage == "source":
    print('alerts,"[1]",1,"{}"')
if stage == "ack":
    (root / "complete").touch()
""")
            stub.chmod(0o755)
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"],
                       TEST_STATE=str(root), KVISIOR_SOURCE_JOURNAL_DSN="source", POSTGRES_DSN="dest")
            worker = WORKER.replace("batch=/work/batch", "batch=" + str(root / "batch"))
            proc = subprocess.Popen(["sh", "-c", worker], env=env, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.PIPE, start_new_session=True)
            try:
                deadline = time.monotonic() + 15
                while not (root / "complete").exists() and time.monotonic() < deadline:
                    self.assertIsNone(proc.poll(), "worker exited during a transient database failure")
                    time.sleep(0.1)
                self.assertTrue((root / "complete").exists(), "worker never acknowledged the batch")
                self.assertIsNone(proc.poll(), "worker must keep running after recovery")
                self.assertGreaterEqual(int((root / "source").read_text()), 3)
                self.assertGreaterEqual(int((root / "dest").read_text()), 2)
                self.assertGreaterEqual(int((root / "ack").read_text()), 2)
            finally:
                import signal
                os.killpg(proc.pid, signal.SIGTERM)
                proc.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
