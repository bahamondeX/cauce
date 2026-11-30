"""Bounded two-origin HTTP/1.1 differential for the migration evaluation."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import runpy
import subprocess
import threading
import time

ROOT = Path("/repo")
HARNESS = runpy.run_path(str(ROOT / "scripts/nginx-compatibility.py"))


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        origin = self.server
        origin.seen.append((self.path, origin.label))
        if self.path == "/held":
            origin.entered.set()
            if not origin.release.wait(5):
                return
        body = f"{origin.label} {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def origin(stack, label, seen, entered, release, port=0):
    server = ThreadingHTTPServer(("127.0.0.1", port), Echo)
    server.label, server.seen = label, seen
    server.entered, server.release = entered, release
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return server.server_port


def binary(engine):
    return "/candidate/cauce" if engine == "v2" else os.environ[engine.upper()]


def configure(engine, least, folder, listen, admin, a, b, *, retry=True, buffered=None, match_body_limit=False):
    if engine != "nginx":
        config = (ROOT / "examples/cauce.yaml").read_text()
        for old, new in ((8080, listen), (9090, admin), (8000, a), (8001, b)):
            config = config.replace(f":{old}", f":{new}")
        config = config.replace("failure_backoff_ms: 500ms", "failure_backoff_ms: 1s\n      resilience: {failures: 1, max_backoff_ms: 1s}")
        if buffered:
            config += "      http_policy:\n        upstream:\n          request_buffer: {mode: buffered, max_bytes: 64KiB, memory_threshold: 64KiB}\n"
        elif buffered is False:
            config += "      http_policy:\n        upstream:\n          request_buffer: {mode: streaming}\n"
        if retry:
            config += "      connect_retry: {rate: 10, concurrent: 1}\n"
        if least:
            config = config.replace("balance: round_robin", "balance: least_inflight")
        path = folder / "cauce.yaml"
        args = [str(path)]
        check = ["check", *args]
    else:
        policy = "least_conn;" if least else ""
        buffering = "proxy_request_buffering off;" if buffered is False else ""
        if match_body_limit:
            buffering += " client_max_body_size 16m;"  # examples/cauce.yaml sets max_body_bytes to 16MiB
        config = f"""daemon off; master_process off; pid {folder}/pid;
error_log stderr notice;
events {{ worker_connections 32; }}
http {{
 log_format peers '$uri|$upstream_addr|$upstream_status';
 access_log {folder}/access peers;
 upstream backends {{ {policy}
 server 127.0.0.1:{a} max_fails=1 fail_timeout=1s;
 server 127.0.0.1:{b} max_fails=1 fail_timeout=1s; }}
 server {{ listen 127.0.0.1:{listen}; location / {{
 proxy_http_version 1.1; proxy_set_header Connection close;
 proxy_next_upstream {'error' if retry else 'off'}; proxy_next_upstream_tries {2 if retry else 1};
 {buffering}proxy_pass http://backends; }} }} }}
"""
        path = folder / "nginx.conf"
        args = ["-p", str(folder), "-c", str(path), "-e", "stderr"]
        check = ["-t", *args]
    path.write_text(config)
    subprocess.run([binary(engine), *check], cwd=folder, check=True,
                   capture_output=True, timeout=5)
    return args, hashlib.sha256(path.read_bytes()).hexdigest()


def exercise(engine, least):
    folder = Path(os.environ["TMPDIR"]) / f"{engine}-{'least' if least else 'round'}"
    folder.mkdir()
    seen, observed = [], []
    entered, release = threading.Event(), threading.Event()
    with ExitStack() as stack:
        a_lifetime = stack.enter_context(ExitStack())
        a = origin(a_lifetime, "A", seen, entered, release)
        b = origin(stack, "B", seen, entered, release)
        listen, admin = HARNESS["available_ports"](2)
        args, digest = configure(engine, least, folder, listen, admin, a, b)
        _, lifecycle = stack.enter_context(HARNESS["launch"](Path(binary(engine)), args, listen, folder))

        def get(path):
            with closing(HTTPConnection("127.0.0.1", listen, timeout=5)) as client:
                client.request("GET", path, headers={"Host": f"localhost:{listen}"})
                response = client.getresponse()
                body = response.read().decode()
                label = body.split(" ")[0]
                assert response.status == 200 and label in ("A", "B") and body == f"{label} {path}", (path, body)
                observed.append({"path": path, "origin": label, "status": response.status,
                                 "id": response.getheader("X-Request-ID")})
                return label

        if least:
            with ThreadPoolExecutor(1) as pool:
                held = pool.submit(get, "/held")
                try:
                    assert entered.wait(2)
                    other = [get("/free1"), get("/free2")]
                finally:
                    release.set()
                busy = held.result()
                assert other[0] == other[1] and other[0] != busy
        else:
            assert [get(f"/healthy{i}") for i in range(4)] == ["A", "B", "A", "B"]
            a_lifetime.close()
            assert get("/fallback") == get("/withdrawn") == "B"
            origin(stack, "A", seen, entered, release, a)
            time.sleep(2.05)  # NGINX fail_timeout uses whole seconds.
            recovered = [get(f"/restored{i}") for i in range(4)]
            assert set(recovered) == {"A", "B"}, recovered
    assert lifecycle["exit_status"] == 0 and not lifecycle["forced_kill"]
    assert Counter(seen) == Counter((r["path"], r["origin"]) for r in observed)
    evidence = {"engine": engine, "mode": "least" if least else "round", "config_sha256": digest,
                "requests": observed, "origin_log": seen}
    if not least:
        evidence["recovery_sequence"] = recovered
        evidence["recovery_split_2_2"] = Counter(recovered) == {"A": 2, "B": 2}
        if engine != "nginx":
            rid = next(r["id"] for r in observed if r["path"] == "/fallback")
            row, = [e for e in map(json.loads, (folder/"logs/access.jsonl").read_text().splitlines()) if e["request_id"] == rid]
            assert row["upstream_id"] == "node" and len(row["attempts"]) == 2
            assert row["attempts"][0]["outcome"] == "upstream_connect_retry"
            evidence["fallback_attempts"] = row["attempts"]
        else:
            line, = [s for s in (folder/"access").read_text().splitlines() if s.startswith("/fallback|")]
            assert line == f"/fallback|127.0.0.1:{a}, 127.0.0.1:{b}|502, 200", line
            evidence["fallback_attempts"] = line
    return evidence


if __name__ == "__main__":
    print(json.dumps([exercise(engine, least) for engine in ("cauce", "nginx", "v2") for least in (False, True)]))
