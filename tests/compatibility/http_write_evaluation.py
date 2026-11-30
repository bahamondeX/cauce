"""One client invocation per fresh pair of synthetic writers, on loopback."""
from contextlib import ExitStack, closing
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import runpy
import socket
import threading

routing = runpy.run_path(str(Path(__file__).with_name("http_routing_evaluation.py")))
BODY = b"synthetic write fixture\x00v1"


class Writer(BaseHTTPRequestHandler):
    def write_record(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.ledger.append({
            "origin": self.server.label, "method": self.command, "path": self.path,
            "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
        })
        if self.server.drop_after_write:
            self.close_connection = True
            return
        reply = f"applied {self.server.label} {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    do_POST = do_PUT = write_record

    def log_message(self, *_):
        pass


def start(stack, label, ledger, *, drop=False):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Writer)
    server.label, server.ledger, server.drop_after_write = label, ledger, drop
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return server.server_port


def expected(engine, phase, retry, method):
    if phase == "healthy":
        return 200, ["A"]
    if phase == "refused":
        return (200, ["B"]) if retry and engine == "nginx" else (502, [])
    if retry and engine == "nginx" and method == "PUT":
        return 200, ["A", "B"]
    return 502, ["A"]


def case(engine, method, phase, retry):
    label = f"{engine}-{method}-{phase}-{'retry' if retry else 'single'}"
    path = f"/writes/{label}"
    folder = Path(os.environ["TMPDIR"]) / label
    folder.mkdir()
    ledger = []
    with ExitStack() as stack:
        if phase == "refused":
            reservation = stack.enter_context(socket.socket())
            reservation.bind(("127.0.0.1", 0))
            a = reservation.getsockname()[1]
        else:
            a = start(stack, "A", ledger, drop=phase == "lost-reply")
        b = start(stack, "B", ledger)
        listen, admin = routing["HARNESS"]["available_ports"](2)
        args, digest = routing["configure"](engine, False, folder, listen, admin, a, b,
                                            retry=retry, buffered=True)
        binary = Path(routing["binary"](engine))
        _, lifecycle = stack.enter_context(routing["HARNESS"]["launch"](binary, args, listen, folder))
        with closing(HTTPConnection("127.0.0.1", listen, timeout=4)) as client:
            client.request(method, path, body=BODY, headers={"Host": f"localhost:{listen}"})
            response = client.getresponse()
            status, reply = response.status, response.read()
    assert lifecycle["exit_status"] == 0 and not lifecycle["forced_kill"]
    code, labels = expected(engine, phase, retry, method)
    assert (status, [e["origin"] for e in ledger]) == (code, labels), (label, status, ledger)
    if status == 200:
        assert reply == f"applied {labels[-1]} {path}".encode()
    assert all(e["method"] == method and e["path"] == path and e["bytes"] == len(BODY)
               and e["sha256"] == hashlib.sha256(BODY).hexdigest() for e in ledger)
    if engine == "nginx":
        line, = (folder/"access").read_text().splitlines()
        uri, addresses, statuses = line.split("|")
        assert uri == path
        attempts = statuses.split(", ")
        assert addresses.split(", ") == [f"127.0.0.1:{port}" for port in (a, b)[:len(attempts)]]
    else:
        event, = map(json.loads, (folder/"logs/access.jsonl").read_text().splitlines())
        assert event["status"] == status
        attempts = [entry["outcome"] for entry in event["attempts"]]
    assert len(attempts) == (2 if labels and labels[-1] == "B" else 1), (label, attempts)
    return dict(case=label, config_sha256=digest, client_status=status,
                client_body_sha256=hashlib.sha256(reply).hexdigest(), upstream_attempts=attempts,
                origin_writes=ledger)


if __name__ == "__main__":
    results = [case(engine, method, phase, retry)
               for engine in ("cauce", "nginx", "v2") for retry in (False, True)
               for method in ("PUT", "POST") for phase in ("healthy", "refused", "lost-reply")]
    print(json.dumps(results))
