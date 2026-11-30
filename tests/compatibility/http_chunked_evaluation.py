"""Bounded HTTP/1.1 chunked upload with an origin read gate and socket pressure witness."""
from contextlib import ExitStack, closing
import hashlib
from http.client import HTTPResponse
import json
import os
from pathlib import Path
import runpy
import select
import socket
import threading
import time

fixture = runpy.run_path(str(Path(__file__).with_name("http_stream_evaluation.py")))
routing = fixture["routing"]
PREFIX = fixture["PREFIX"]
BLOCK = 16 * 1024
BLOCKS = 960
LIMIT = len(PREFIX) + BLOCK * BLOCKS
DEADLINE = 8


def block(index):
    return index.to_bytes(4, "big") * (BLOCK // 4)


def frame(data):
    return f"{len(data):x}\r\n".encode() + data + b"\r\n"


class ChunkReceiver(fixture["Receiver"]):
    def do_POST(self):
        s = self.server.session
        row = {"path": self.path, "bytes": 0, "origin": self.server.label,
               "upstream_client_port": self.client_address[1]}
        s.uploads.append(row)
        digest = hashlib.sha256()
        self.connection.settimeout(DEADLINE)
        try:
            assert self.request_version == "HTTP/1.1"
            assert self.headers.get("Transfer-Encoding", "").lower() == "chunked"
            assert "Content-Length" not in self.headers
            while True:
                header = self.rfile.readline(128)
                if not header:
                    row["end"] = "eof"
                    break
                size = int(header.strip(), 16)
                assert 0 <= size <= LIMIT - row["bytes"]
                if size == 0:
                    assert self.rfile.readline(128) == b"\r\n"
                    row["end"] = "terminator"
                    assert row["bytes"] == LIMIT and digest.hexdigest() == s.expected
                    s.commits.append(self.path)
                    self.send_body(digest.hexdigest().encode())
                    break
                data = self.rfile.read(size)
                row["bytes"] += len(data)
                digest.update(data)
                assert len(data) == size and self.rfile.read(2) == b"\r\n"
                if row["bytes"] == len(PREFIX):
                    assert digest.digest() == hashlib.sha256(PREFIX).digest()
                    s.prefix.set()
                    assert s.resume.wait(DEADLINE)
        except ConnectionResetError:
            row["end"] = "reset"
        finally:
            row["sha256"] = digest.hexdigest()
            s.done.set()


def complete(sock, session, port):
    deadline = time.monotonic() + DEADLINE
    sent = len(frame(PREFIX))
    witness = None
    sock.setblocking(False)
    for i in range(BLOCKS):
        pending = memoryview(frame(block(i)))
        while pending:
            assert time.monotonic() < deadline, "upload deadline exceeded"
            try:
                count = sock.send(pending)
                assert count
                sent += count
                pending = pending[count:]
            except BlockingIOError:
                if select.select([], [sock], [], 0.25)[1] or witness is not None:
                    continue
                assert not session.resume.is_set() and not session.done.is_set()
                fixture["probe"](port, "/while-paused")
                # Require continued non-writability through the independent GET.
                if select.select([], [sock], [], 0)[1]:
                    raise AssertionError("transient pressure witness")
                witness = sent
                session.resume.set()
    assert witness is not None, "body cap exhausted before pressure was observed"
    sock.settimeout(DEADLINE)
    sock.sendall(b"0\r\n\r\n")
    with closing(HTTPResponse(sock)) as response:
        response.begin()
        assert response.status == 200 and response.read() == session.expected.encode()
    return witness


def residual_sockets(ports):
    # Ports belong exclusively to this isolated fixture. TIME_WAIT is kernel bookkeeping.
    active = []
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        _, local, peer, state, *_ = line.split()
        if state != "06" and any(int(addr.split(":")[1], 16) in ports for addr in (local, peer)):
            active.append(state)
    return active


def case(engine, abort):
    folder = Path(os.environ["TMPDIR"]) / f"{engine}-{'abort' if abort else 'pressure'}"
    folder.mkdir()
    session = fixture["Session"]()
    expected = hashlib.sha256(PREFIX)
    for i in range(BLOCKS):
        expected.update(block(i))
    session.expected = expected.hexdigest()
    servers = []
    with ExitStack() as stack:
        for label in ("A", "B"):
            server = fixture["Origin"](session, label, ChunkReceiver)
            server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
            thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            stack.callback(fixture["stop_origin"], server, thread)
            servers.append(server)
        port, admin = routing["HARNESS"]["available_ports"](2)
        ports = [srv.server_port for srv in servers]
        args, config_sha = routing["configure"](engine, False, folder, port, admin, *ports,
                                                retry=False, buffered=False, match_body_limit=True)
        _, life = stack.enter_context(routing["HARNESS"]["launch"](Path(routing["binary"](engine)), args, port, folder))
        with socket.create_connection(("127.0.0.1", port), DEADLINE) as sock:
            downstream_client_port = sock.getsockname()[1]
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
            sock.sendall((f"POST /upload HTTP/1.1\r\nHost: localhost:{port}\r\n"
                          "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").encode() + frame(PREFIX))
            assert session.prefix.wait(4), "origin did not receive prefix before client continuation"
            if abort:
                fixture["probe"](port, "/while-paused")
                session.resume.set()
                witness = None
            else:
                witness = complete(sock, session, port)
        assert session.done.wait(4)
        row, = session.uploads
        assert row["end"] in (("eof", "reset") if abort else ("terminator",))
        assert row["bytes"] == (len(PREFIX) if abort else LIMIT)
        assert row["sha256"] == (hashlib.sha256(PREFIX).hexdigest() if abort else session.expected)
        assert session.commits == ([] if abort else ["/upload"])
        fixture["probe"](port, "/after")
        assert session.probes == ["/while-paused", "/after"]
        stop = time.monotonic()
        workers = [w for srv in servers for w in srv.workers]
        assert len(workers) == 3
        for w in workers:
            w.join(max(0, stop + 4 - time.monotonic()))
            assert not w.is_alive()
        upload_ports = [downstream_client_port, row["upstream_client_port"]]
        while residual_sockets(upload_ports) and time.monotonic() < stop + 4:
            time.sleep(0.02)
        assert not residual_sockets(upload_ports), "upload sockets still active before shutdown"
    assert life["exit_status"] == 0 and not life["forced_kill"]
    while residual_sockets([port, admin, *ports]) and time.monotonic() < stop + 4:
        time.sleep(0.02)
    cleanup = time.monotonic() - stop
    assert not residual_sockets([port, admin, *ports]) and cleanup <= 4
    return dict(engine=engine, abort=abort, config_sha256=config_sha, client_status=None if abort else 200,
                origin=row, commits=len(session.commits), probes=session.probes, workers_joined=len(workers),
                upload_sockets_active_before_shutdown=0, cleanup_seconds=cleanup, residual_non_time_wait=0, proxy_lifecycle=life,
                chunk_framed_bytes_accepted_at_pressure=witness, nonwritable_window_ms=250 if witness else None)


if __name__ == "__main__":
    print(json.dumps([case(engine, abort) for engine in ("cauce", "nginx", "v2") for abort in (False, True)]))
