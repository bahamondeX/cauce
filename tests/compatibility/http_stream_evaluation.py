"""Observe prefix delivery, completion and disconnect with bounded loopback uploads."""
from contextlib import ExitStack, closing
import hashlib
from http.client import HTTPConnection, HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import runpy
import socket
import threading
import time

routing = runpy.run_path(str(Path(__file__).with_name("http_routing_evaluation.py")))
PREFIX = bytes(range(256)) * 16
TAIL = b"tail\x00" * 1600
BODY = PREFIX + TAIL
DEADLINE = 4


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Session:
    def __init__(self):
        self.prefix = threading.Event()
        self.resume = threading.Event()
        self.done = threading.Event()
        self.uploads = []
        self.probes = []
        self.commits = []


class Receiver(BaseHTTPRequestHandler):
    def send_body(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.session.probes.append(self.path)
        self.send_body(self.path.encode())

    def do_POST(self):
        session = self.server.session
        row = {"origin": self.server.label, "path": self.path, "http_version": self.request_version}
        session.uploads.append(row)
        self.connection.settimeout(DEADLINE)
        try:
            assert self.request_version == "HTTP/1.1"
            assert self.headers["Content-Length"] == str(len(BODY))
            head = self.rfile.read(len(PREFIX))
            assert head == PREFIX
            session.prefix.set()
            assert session.resume.wait(DEADLINE)
            try:
                tail = self.rfile.read(len(TAIL))
                outcome = "complete" if len(tail) == len(TAIL) else "eof"
            except ConnectionResetError:
                tail, outcome = b"", "reset"
            data = head + tail
            row.update(bytes_read=len(data), body_sha256=digest(data), outcome=outcome)
            if outcome == "complete":
                assert data == BODY
                session.commits.append(self.path)
                self.send_body(digest(data).encode())
        finally:
            session.done.set()

    def log_message(self, *_):
        pass


class Origin(ThreadingHTTPServer):
    def __init__(self, session, label, handler=Receiver):
        super().__init__(("127.0.0.1", 0), handler)
        self.session, self.label = session, label
        self.workers = []

    def process_request_thread(self, request, address):
        self.workers.append(threading.current_thread())
        super().process_request_thread(request, address)


def stop_origin(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(DEADLINE)
    assert not thread.is_alive()


def probe(port, path):
    with closing(HTTPConnection("127.0.0.1", port, timeout=DEADLINE)) as client:
        client.request("GET", path, headers={"Host": f"localhost:{port}"})
        reply = client.getresponse()
        assert reply.status == 200 and reply.read() == path.encode()


def case(engine, disconnect):
    mode = "disconnect" if disconnect else "complete"
    folder = Path(os.environ["TMPDIR"]) / f"{engine}-{mode}"
    folder.mkdir()
    session = Session()
    servers = []
    with ExitStack() as stack:
        for label in ("A", "B"):
            server = Origin(session, label)
            thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            stack.callback(stop_origin, server, thread)
            servers.append(server)
        port, admin = routing["HARNESS"]["available_ports"](2)
        args, config_sha = routing["configure"](engine, False, folder, port, admin,
                                                *(s.server_port for s in servers), retry=False, buffered=False)
        _, lifecycle = stack.enter_context(routing["HARNESS"]["launch"](
            Path(routing["binary"](engine)), args, port, folder))
        with socket.create_connection(("127.0.0.1", port), DEADLINE) as upload:
            headers = (f"POST /upload HTTP/1.1\r\nHost: localhost:{port}\r\n"
                       f"Content-Length: {len(BODY)}\r\nConnection: close\r\n\r\n")
            upload.sendall(headers.encode() + PREFIX)
            assert session.prefix.wait(DEADLINE), "prefix not forwarded before tail"
            if not disconnect:
                upload.sendall(TAIL)
            probe(port, "/while-paused")
            assert not session.done.is_set() and not session.commits
            session.resume.set()
            if not disconnect:
                with closing(HTTPResponse(upload)) as reply:
                    reply.begin()
                    assert reply.status == 200 and reply.read() == digest(BODY).encode()
        assert session.done.wait(DEADLINE), "upload worker did not finish before deadline"
        probe(port, "/after")
        assert session.probes == ["/while-paused", "/after"]
        row, = session.uploads
        expected = PREFIX if disconnect else BODY
        assert row["bytes_read"] == len(expected) and row["body_sha256"] == digest(expected)
        assert row["outcome"] in (("eof", "reset") if disconnect else ("complete",))
        assert session.commits == ([] if disconnect else ["/upload"])
        workers = [worker for server in servers for worker in server.workers]
        assert len(workers) == 3
        stop_by = time.monotonic() + DEADLINE
        for worker in workers:
            worker.join(max(0, stop_by - time.monotonic()))
            assert not worker.is_alive()
    assert lifecycle["exit_status"] == 0 and not lifecycle["forced_kill"]
    return dict(engine=engine, mode=mode, config_sha256=config_sha, uploads=session.uploads,
                client_bytes_sent=len(expected), client_status=None if disconnect else 200,
                probes=session.probes, commits=session.commits, workers_joined=len(workers),
                deadline_seconds=DEADLINE, lifecycle=lifecycle)


if __name__ == "__main__":
    print(json.dumps([case(engine, abort) for engine in ("cauce", "nginx", "v2") for abort in (False, True)]))
