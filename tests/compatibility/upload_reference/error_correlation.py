"""Observe a committed POST, passive exclusion, and one reconciliation read."""
from contextlib import closing, ExitStack
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import time
from uuid import UUID

HERE = Path(__file__).resolve().parent
fixture = runpy.run_path(str(HERE / "evaluate.py"))
launch = fixture["HARNESS"]["launch"]
logs = fixture["logs"]
wait_for = fixture["wait_for"]
PORT, ORIGIN = fixture["PORT"], fixture["ORIGIN"]
WINDOW_MS = 1500
CLIENT_ID = "reference-client-marker"
BODY = b"reference operation"
DIGEST = hashlib.sha256(BODY).hexdigest()


def call(port, method, path, trace, **kwargs):
    headers = kwargs.pop("headers", {})
    headers.setdefault("Host", "gateway.test")
    headers.update({"traceparent": trace, "X-Request-ID": CLIENT_ID})
    with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as client:
        client.request(method, path, headers=headers, **kwargs)
        response = client.getresponse()
        return response.status, response.headers.get_all("X-Request-ID", []), response.read()


def scenario(name, binary):
    folder = Path(os.environ["TMPDIR"]) / name
    app = folder / "reference"
    app.mkdir(parents=True)
    cfg = folder / "evaluation.yaml"
    template = (HERE / "evaluation.yaml").read_text()
    assert template.count("failure_backoff_ms: 100ms") == 1
    cfg.write_text(template.replace("failure_backoff_ms: 100ms", f"failure_backoff_ms: {WINDOW_MS}ms"))
    subprocess.run([binary, "check", cfg], cwd=folder, check=True, stdout=sys.stderr, timeout=5)
    observed = []

    def request(method, path, expected, **kwargs):
        # A different valid span per call also identifies a baseline access event
        # when v2 omits its response header.
        span = len(observed) + 1
        trace = f"00-0123456789abcdef0123456789abcdef-{span:016x}-01"
        status, ids, data = call(PORT, method, path, trace, **kwargs)
        assert status == expected
        entry, = wait_for(lambda: [e for e in logs(folder / "access.jsonl") if e["traceparent"] == trace])
        rid = entry["request_id"]
        assert entry["status"] == expected and UUID(rid).version == 4
        assert rid not in [r["id"] for r in observed]
        assert ids == ([] if name == "v2" and expected in (502, 503) else [rid])
        hits = [e for e in logs(app / "origin.jsonl") if e.get("traceparent") == trace]
        if expected == 503:
            assert not hits and not entry["attempts"] and entry["upstream_id"] is None
        else:
            hit, = hits
            assert hit["rid"] == rid and len(entry["attempts"]) == 1
        if expected in (502, 503):
            reason = {502: "upstream_headers_error", 503: "no_healthy_upstream"}[expected]
            assert data == reason.encode() and entry["reason"] == reason
        observed.append(dict(status=status, id=rid, response_ids=ids, traceparent=trace,
                             origin_event=hits, reason=entry["reason"], attempts=len(entry["attempts"]),
                             upstream=entry["upstream_id"], body=data.decode()))
        return data

    with ExitStack() as stack:
        stack.enter_context(launch(Path(sys.executable), ["-IB", HERE / "service.py", str(ORIGIN)], ORIGIN, app))
        _, lifecycle = stack.enter_context(launch(binary, [cfg], PORT, folder))
        began = time.monotonic()
        request("POST", "/objects/example", 502, body=BODY, headers={
            "Idempotency-Key": "once", "X-Fixture-Gate": "lose-ack", "X-Content-SHA256": DIGEST})
        after_failure = time.monotonic()
        status, _, direct = call(ORIGIN, "GET", "/operations/once", "00-" + "1"*32 + "-" + "2"*16 + "-01")
        assert status == 200 and json.loads(direct)["sha256"] == DIGEST
        request("GET", "/operations/once", 503)
        before_expiry_ms = (time.monotonic() - began) * 1000
        assert before_expiry_ms < WINDOW_MS, "inconclusive: exclusion check missed the configured window"
        # The failure is recorded between began and after_failure. Bound both sides
        # without treating the time of a successful request as the policy oracle.
        time.sleep(max(0, after_failure + WINDOW_MS / 1000 - time.monotonic()))
        after_expiry_ms = (time.monotonic() - after_failure) * 1000
        assert after_expiry_ms >= WINDOW_MS
        assert request("GET", "/operations/once", 200) == direct
        with closing(sqlite3.connect(f"file:{app}/reference.sqlite?mode=ro", uri=True)) as db:
            assert db.execute("SELECT id,rid FROM operations").fetchall() == [
                (json.loads(direct)["operation"], observed[0]["id"])]
            assert db.execute("SELECT body FROM objects").fetchall() == [(BODY,)]
        assert sum(e["event"] == "committed" for e in logs(app / "origin.jsonl")) == 1
    assert lifecycle["exit_status"] == 0 and not lifecycle["forced_kill"]
    return dict(engine=name, observations=observed, config_sha256=hashlib.sha256(cfg.read_bytes()).hexdigest(),
                window_ms=WINDOW_MS, within_window_upper_ms=before_expiry_ms, after_window_lower_ms=after_expiry_ms,
                direct_lookup_status=status, objects=1, operations=1, proxy=lifecycle)


def disabled_log_rejection():
    folder = Path(os.environ["TMPDIR"]) / "disabled"
    folder.mkdir()
    cfg = folder / "evaluation.yaml"
    template = (HERE / "evaluation.yaml").read_text()
    assert template.count("enabled: true") == 1
    cfg.write_text(template.replace("enabled: true", "enabled: false"))
    with launch(Path("/candidate/cauce"), [cfg], PORT, folder):
        status, ids, body = call(PORT, "GET", "/", "00-" + "3"*32 + "-" + "4"*16 + "-01",
                                 headers={"Host": "unconfigured.test"})
        assert status == 404 and body == b"route_not_found"
        rid, = ids
        assert UUID(rid).version == 4
    assert not (folder / "access.jsonl").exists()
    return dict(status=status, body=body.decode(), response_id=rid, access_log_created=False)


if __name__ == "__main__":
    print(json.dumps(dict(scenarios=[scenario("v2", "/v2/cauce"), scenario("candidate", "/candidate/cauce")],
                          disabled_log_rejection=disabled_log_rejection())))
