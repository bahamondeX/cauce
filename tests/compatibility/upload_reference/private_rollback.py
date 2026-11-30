"""Check the staged installation and restart its v2 predecessor on the same data."""
from contextlib import closing
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys

launch = runpy.run_path("/repo/scripts/nginx-compatibility.py")["launch"]
kit = Path("/kit")
work = Path(os.environ["TMPDIR"])
body = b"verified rollback fixture"
digest = hashlib.sha256(body).hexdigest()


def call(method, path, expected, **kwargs):
    headers = {"Host": "gateway.test", **kwargs.pop("headers", {})}
    with closing(HTTPConnection("127.0.0.1", 18443, timeout=3)) as client:
        client.request(method, path, headers=headers, **kwargs)
        r = client.getresponse()
        assert r.status == expected and r.getheader("X-Request-ID")
        return r.read()


def main():
    manifest = kit / "SHA256SUMS"
    subprocess.run(["sha256sum", "-c", str(manifest)], cwd=kit, check=True, stdout=sys.stderr)
    cfg = kit / "evaluation.yaml"
    for engine in ("candidate", "rollback"):
        subprocess.run([kit / engine / "cauce", "check", cfg], cwd=work, check=True, timeout=5, stdout=sys.stderr)
    app = work / "app-state"
    app.mkdir()
    with launch(Path(sys.executable), ["-IB", kit / "service.py", "18080"], 18080, app):
        with launch(kit / "candidate/cauce", [cfg], 18443, work) as (_, first):
            operation = json.loads(call("POST", "/objects/sample", 201, body=body, headers={
                "Idempotency-Key": "rollback", "X-Content-SHA256": digest}))
            assert operation["destination"] == "sample" and operation["sha256"] == digest
        with launch(kit / "rollback/cauce", [cfg], 18443, work) as (_, second):
            assert json.loads(call("GET", "/operations/rollback", 200)) == operation
            assert call("GET", "/objects/sample", 200) == body
    with closing(sqlite3.connect(f"file:{app}/reference.sqlite?mode=ro", uri=True)) as db:
        assert db.execute("SELECT id FROM operations").fetchall() == [(operation["operation"],)]
        assert db.execute("SELECT body FROM objects").fetchall() == [(body,)]
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert all(p["exit_status"] == 0 and not p["forced_kill"] for p in (first, second))
    print(json.dumps(dict(manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
                          candidate_status=201, rollback_statuses=[200, 200], operation=operation,
                          durable_operations=1, durable_objects=1, integrity_check="ok",
                          candidate_stop=first, rollback_stop=second)))


if __name__ == "__main__":
    main()
