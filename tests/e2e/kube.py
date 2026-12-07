"""Run kubectl locally, or over a single SSH connection for an off-cluster browser."""

import json
import os
import shlex
import subprocess


WORKER = """
import json, subprocess, sys
print("ready", flush=True)
for line in sys.stdin:
    args, body = json.loads(line)
    try:
        p = subprocess.run(["kubectl", *args], input=body, capture_output=True, text=True, timeout=45)
        reply = [p.returncode, p.stdout, p.stderr]
    except (OSError, subprocess.TimeoutExpired) as e:
        reply = [1, "", str(e)]
    print(json.dumps(reply), flush=True)
"""


class Kubectl:
    def __init__(self):
        self.context = os.environ["WOLFEE_KUBE_CONTEXT"]
        self.worker = None
        if target := os.environ.get("WOLFEE_KUBE_SSH"):
            cmd = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "-o",
                   "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "-o", "StrictHostKeyChecking=yes",
                   "--", target, "python3 -u -c " + shlex.quote(WORKER)]
            self.worker = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           text=True, encoding="utf-8")
            if self.worker.stdout.readline().strip() != "ready":
                self.close()
                raise RuntimeError("Could not start the remote kubectl session")

    def close(self):
        if self.worker:
            self.worker.stdin.close()
            try:
                self.worker.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.worker.kill()
                self.worker.wait()
            self.worker.stdout.close()

    def __call__(self, *args, body=None, check=True):
        options = ["--context", self.context, "--request-timeout=25s", *args]
        data = json.dumps(body) if body is not None else ""
        if self.worker:
            self.worker.stdin.write(json.dumps([options, data]) + "\n")
            self.worker.stdin.flush()
            line = self.worker.stdout.readline()
            if not line:
                raise RuntimeError("Remote kubectl session closed before returning the result")
            result = subprocess.CompletedProcess(args, *json.loads(line))
        else:
            result = subprocess.run(["kubectl", *options], input=data, capture_output=True, text=True, timeout=45)
        if check and result.returncode:
            raise RuntimeError(f"kubectl {args[0]} failed: {result.stderr.strip()}")
        return result
