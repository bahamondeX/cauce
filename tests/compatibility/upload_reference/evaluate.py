"""Acceptance of the disposable SQLite application through one live proxy."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import runpy
import socket
import sqlite3
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
HARNESS = runpy.run_path("/repo/scripts/nginx-compatibility.py")
BODY = bytes(range(256)) * 48
DIGEST = hashlib.sha256(BODY).hexdigest()
PREFIX = 4096
PORT, ORIGIN = 18443, 18080


def wait_for(check):
    end = time.monotonic() + 5
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(.01)
    raise AssertionError(f"deadline: {check}")


def logs(path):
    return [json.loads(s) for s in path.read_text().splitlines()] if path.exists() else []


def run(engine):
    folder = Path(os.environ["TMPDIR"]) / engine
    app = folder / "app"
    app.mkdir(parents=True)
    proxy_log = folder / "access.jsonl"
    if engine == "v2":
        binary = Path("/candidate/cauce")
        cfg = folder / "evaluation.yaml"
        cfg.write_bytes((HERE/"evaluation.yaml").read_bytes())
        args, check = [cfg], ["check", cfg]
    else:
        binary = Path(os.environ.pop("NGINX"))
        cfg = folder / "nginx.conf"
        cfg.write_text(f"""daemon off; master_process off; pid {folder}/pid;
error_log stderr notice; events {{ worker_connections 32; }}
http {{
 log_format lab escape=json '{{"request_id":"$request_id","status":$status}}';
 access_log {proxy_log} lab;
 server {{ listen 127.0.0.1:{PORT}; server_name gateway.test;
 location / {{ proxy_pass http://127.0.0.1:{ORIGIN}; proxy_http_version 1.1;
 proxy_request_buffering off; proxy_next_upstream off; proxy_set_header Connection close;
 proxy_set_header X-Request-ID $request_id; add_header X-Request-ID $request_id always; }} }}
}}
""")
        args = ["-p", str(folder), "-c", cfg, "-e", "stderr"]
        check = ["-t", *args]
    subprocess.run([binary, *check], cwd=folder, check=True, timeout=5, stdout=subprocess.DEVNULL)
    calls, states = [], []

    def request(method, path, status, body=None, allow_backoff=False, **headers):
        http_headers = {"Host": "gateway.test", **headers}
        prior = {e["request_id"] for e in logs(proxy_log)}
        with closing(HTTPConnection("127.0.0.1", PORT, timeout=5)) as c:
            c.request(method, path, body=body, headers=http_headers)
            r = c.getresponse()
            data = r.read()
            unavailable = allow_backoff and method == "GET" and r.status == 503
            assert r.status == status or unavailable, (engine, method, path, r.status, status)
            client_id = r.getheader("X-Request-ID")
            if client_id is None:
                # Only one outstanding call of this status. Bind the observation before another call starts.
                assert r.status in (502, 503)
                matches = wait_for(lambda: [e for e in logs(proxy_log)
                                            if e["request_id"] not in prior and e["status"] == r.status])
                entry, = matches
                log_id = entry["request_id"]
            else:
                log_id = client_id
            calls.append(dict(method=method, path=path, status=r.status, client_id=client_id, log_id=log_id))
            return None if unavailable else data

    def put(key, dest, status, body=BODY, gate="", digest=None):
        return request("POST", "/objects/"+dest, status, body, **{
            "Idempotency-Key": key, "X-Content-SHA256": digest or hashlib.sha256(body).hexdigest(),
            "X-Fixture-Gate": gate})

    def state(phase, keys, *, staged=False):
        with closing(sqlite3.connect(f"file:{app}/reference.sqlite?mode=ro", uri=True)) as db:
            records = db.execute("SELECT key,id,dest,digest,rid FROM operations ORDER BY key").fetchall()
            objects = {dest: hashlib.sha256(body).hexdigest() for dest, body in db.execute("SELECT dest,body FROM objects")}
            assert db.execute("pragma integrity_check").fetchone() == ("ok",)
        assert [r[0] for r in records] == sorted(keys)
        assert len(objects) == len(records) and all(objects[r[2]] == DIGEST == r[3] for r in records)
        sizes = [p.stat().st_size for p in (app/"staging").iterdir()]
        assert sizes == ([PREFIX] if staged else [])
        states.append(dict(phase=phase, operations=records, objects=objects, temp_bytes=sizes))
        return records

    def prefix(key):
        c = socket.create_connection(("127.0.0.1", PORT), 5)
        c.sendall((f"POST /objects/{key} HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: {len(BODY)}\r\n"
                   f"Idempotency-Key: {key}\r\nX-Content-SHA256: {DIGEST}\r\n\r\n").encode() + BODY[:PREFIX])
        wait_for(lambda: any(e.get("key")==key and e["event"]=="staged" for e in logs(app/"origin.jsonl")))
        return c

    def start_app(stack):
        return stack.enter_context(HARNESS["launch"](Path(sys.executable), ["-IB", HERE/"service.py", str(ORIGIN)], ORIGIN, app))[0]

    with ExitStack() as stack:
        app_life = stack.enter_context(ExitStack())
        process = start_app(app_life)
        proxy, lifecycle = stack.enter_context(HARNESS["launch"](binary, args, PORT, folder))
        result = json.loads(put("one", "first", 201))
        assert json.loads(request("GET", "/operations/one", 200)) == result
        assert request("GET", "/objects/first", 200) == BODY
        state("complete", ["one"])

        with prefix("abort"):
            request("GET", "/operations/abort", 404)
            request("GET", "/objects/abort", 404)
            state("partial-private", ["one"], staged=True)
        abort_start = time.monotonic()
        wait_for(lambda: not list((app/"staging").iterdir()) and
                 any(e["event"] == "handler_finished" and e["key"] == "abort"
                     for e in logs(app/"origin.jsonl")))
        abort_cleanup_seconds = time.monotonic() - abort_start
        assert any(e["event"]=="incomplete" and e["bytes"]==PREFIX for e in logs(app/"origin.jsonl"))
        request("GET", "/operations/one", 200)
        put("bad", "bad", 422, digest="0"*64)
        state("abort-and-invalid-digest", ["one"])

        put("lost", "second", 502, gate="lose-ack")
        state("commit-without-ack", ["lost","one"])
        recovered = json.loads(wait_for(lambda: request("GET", "/operations/lost", 200, allow_backoff=True)))
        assert recovered["destination"]=="second" and recovered["sha256"]==DIGEST
        assert request("GET", "/objects/second", 200) == BODY
        assert json.loads(put("lost", "second", 200)) == recovered
        put("lost", "second", 409, body=b"other")
        put("lost", "other", 409)
        state("replayed-and-conflicts", ["lost","one"])

        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(put, "slow", "third", 201, gate="pause")
            wait_for(lambda: any(e.get("key")=="slow" for e in logs(app/"origin.jsonl")))
            state("paused-writer", ["lost","one"], staged=True)
            request("GET", "/operations/slow", 404)
            assert request("GET", "/objects/second", 200) == BODY
            release_start = time.monotonic()
            (app/"resume").touch()
            slow = json.loads(future.result(timeout=5))
        wait_for(lambda: any(e["event"] == "handler_finished" and e["key"] == "slow"
                             for e in logs(app/"origin.jsonl")))
        slow_release_seconds = time.monotonic() - release_start
        assert slow_release_seconds < 5
        keys = ["lost","one","slow"]
        before = state("slow-complete", keys)
        with prefix("interrupted"):
            state("restart-cut", keys, staged=True)
            process.kill()
            process.wait(timeout=5)
            assert process.returncode == -9
            assert [p.stat().st_size for p in (app/"staging").iterdir()] == [PREFIX]
        app_life.close()
        started = time.monotonic()
        start_app(stack)
        assert state("reopened-database", keys) == before
        for key, saved in [("lost", recovered), ("one", result), ("slow", slow)]:
            assert json.loads(wait_for(lambda: request("GET", "/operations/"+key, 200, allow_backoff=True))) == saved
        request("GET", "/objects/interrupted", 404)
        request("GET", "/operations/interrupted", 404)
        restart_seconds = time.monotonic()-started
        assert restart_seconds < 5 and proxy.poll() is None
    events = logs(app/"origin.jsonl")
    access = {e["request_id"]: e["status"] for e in logs(proxy_log)}
    origin_ids = {e["rid"] for e in events}
    for call in calls:
        rid = call["log_id"]
        assert access.get(rid) == call["status"], (engine, call, access.get(rid))
        assert (rid in origin_ids) == (call["status"] != 503), (engine, call)
    commits = [e for e in events if e["event"]=="committed"]
    assert len(commits)==3 and {e["rid"] for e in commits} == {r[4] for r in before}
    assert len([e for e in events if e["event"]=="replayed"])==1
    assert lifecycle["exit_status"]==0 and not lifecycle["forced_kill"]
    return dict(engine=engine, config_sha256=hashlib.sha256(cfg.read_bytes()).hexdigest(),
                calls=calls, origin_events=events, proxy_status_by_id=access, database_snapshots=states,
                abort_cleanup_seconds=abort_cleanup_seconds, slow_release_seconds=slow_release_seconds,
                restart_and_queries_seconds=restart_seconds, proxy_lifecycle=lifecycle, application_restart="SIGKILL after staged prefix")


if __name__ == "__main__":
    print(json.dumps([run(engine) for engine in ("v2","nginx")]))
