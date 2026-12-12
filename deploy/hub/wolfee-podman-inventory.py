#!/usr/bin/python3
"""Publish exact local Podman IDs to the node's Tracee relay."""
import os
from pathlib import Path
import re
import selectors
import subprocess
import tempfile
import time

DIRECTORY = Path("/var/lib/wolfee-watcher/tracee-source")
ID = re.compile(rb"[0-9a-f]{64}")
PODMAN = "/usr/bin/podman"


def publish(ids):
    with tempfile.NamedTemporaryFile(dir=DIRECTORY, delete=False) as out:
        try:
            for item in sorted(ids):
                out.write(item + b"\n")
            out.flush()
            os.fchmod(out.fileno(), 0o644)
            os.replace(out.name, DIRECTORY / "podman.ids")
        finally:
            Path(out.name).unlink(missing_ok=True)


def inventory():
    data = subprocess.check_output(
        [PODMAN, "ps", "-aq", "--no-trunc"], timeout=10
    ).splitlines()
    if not all(ID.fullmatch(item) for item in data):
        raise ValueError("Unexpected Podman ID format")
    return set(data)


def main():
    DIRECTORY.mkdir(parents=True, exist_ok=True)
    # A periodic snapshot recovers from missed lifecycle notifications.
    # Retain short-lived identities briefly while Tracee drains its buffers.
    cmd = [PODMAN, "events", "--since", "2m", "--filter", "type=container",
           "--filter", "event=create", "--format", "{{.ID}}"]
    recent = {}
    next_scan = 0
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, bufsize=0) as events:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(events.stdout, selectors.EVENT_READ)
                while True:
                    now = time.monotonic()
                    if now >= next_scan:
                        ids = inventory()
                        recent = {k: v for k, v in recent.items() if v > now}
                        recent.update((item, now + 120) for item in ids)
                        publish(recent)
                        next_scan = now + 30
                    if selector.select(max(0, next_scan - time.monotonic())):
                        line = events.stdout.readline()
                        if not line:
                            raise RuntimeError("Podman event stream closed")
                        item = line.strip()
                        if ID.fullmatch(item) and item not in recent:
                            recent[item] = time.monotonic() + 120
                            publish(recent)
        finally:
            events.terminate()


if __name__ == "__main__":
    main()
