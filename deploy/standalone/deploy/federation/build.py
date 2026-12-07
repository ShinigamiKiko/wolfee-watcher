"""Build the edge compatible with the hub from its archived v1.0.0 source."""
import os
from pathlib import Path
import shutil
import subprocess

from install import IMAGE


def main():
    os.umask(0o077)
    original = Path("/root/ww-releases/v1.0.0/src")
    work = Path("/opt/wolfee-releases/20261128-delivery/federation-build")
    for module in ("kvisior", "pkg"):
        shutil.copytree(original / module, work / module, dirs_exist_ok=True)
    main_go = work / "kvisior/main.go"
    source = main_go.read_text()
    old = 'mux.Handle("/v1/stream", authed(fed.route(evHub)))'
    if source.count(old) != 1:
        raise RuntimeError("The archived release has a different federation handler")
    if '"github.com/jackc/pgx/v5/pgxpool"' not in source:
        source = source.replace("import (", 'import (\n"github.com/jackc/pgx/v5/pgxpool"', 1)
    local_watch = "registerForensicRoutes(mux, st, podWatchMgr, authed, fed)"
    if source.count(local_watch) != 1:
        raise RuntimeError("Unexpected watch route registration")
    source = source.replace(local_watch, "registerForensicRoutes(mux, st, sourceWatch{podWatchMgr, journalPool}, authed, fed)")
    subprocess.run(["git", "apply", "--directory=kvisior", "-p2",
                    str(Path(__file__).with_name("watch-routes.patch").resolve())], cwd=work, check=True)
    adapter = work / "kvisior/source_watch.go"
    shutil.copyfile(Path(__file__).with_name("source_watch.go.in"), adapter)
    adapter_test = work / "kvisior/source_watch_test.go"
    shutil.copyfile(Path(__file__).with_name("source_watch_test.go.in"), adapter_test)
    main_go.write_text(source.replace(old, '''
        journalPool, err := pgxpool.New(ctx, os.Getenv("KVISIOR_SOURCE_JOURNAL_DSN"))
        if err != nil { fatal("journal configuration invalid", "error", err) }
        defer journalPool.Close()
        mux.Handle("/v1/stream", authed(fed.route(edgeJournal(journalPool, evHub))))'''))
    journal = work / "kvisior/edge_journal.go"
    shutil.copyfile(Path(__file__).with_name("journal.go.in"), journal)
    journal_test = work / "kvisior/edge_journal_test.go"
    shutil.copyfile(Path(__file__).with_name("journal_test.go.in"), journal_test)
    subprocess.run(["gofmt", "-w", main_go, journal, journal_test, adapter, adapter_test, work / "kvisior/forensicapi.go"], check=True)
    subprocess.run(["podman", "build", "--layers", "--build-arg", "VERSION=1.0.0+delivery-journal",
                    "-f", "kvisior/Dockerfile", "-t", IMAGE, "."], cwd=work, check=True)
    with subprocess.Popen(["podman", "save", IMAGE], stdout=subprocess.PIPE) as export:
        with export.stdout as stream:
            subprocess.run(["ctr", "-n", "k8s.io", "images", "import", "-"], stdin=stream, check=True)
        if export.wait():
            raise RuntimeError("Could not export the edge image")


if __name__ == "__main__":
    main()
