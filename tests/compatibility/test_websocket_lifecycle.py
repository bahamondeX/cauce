"""Loopback WebSocket ownership and retirement on the exact candidate binary."""
from base64 import b64encode
from contextlib import ExitStack
from hashlib import sha1
import json
from pathlib import Path
import socket
import socketserver
import tempfile
import threading
import time
import tomllib
import unittest

from test_runtime_semantics import BIN, ROOT, RUNNER


GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
KEY = b64encode(b"milestone-15-ws!")


def read_headers(wire):
    first = wire.readline().strip()
    headers = {}
    while line := wire.readline().strip():
        name, value = line.split(b":", 1)
        headers[name.lower()] = value.strip()
    return first, headers


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        line, headers = read_headers(self.rfile)
        if not line.startswith(b"GET ") or headers.get(b"upgrade") != b"websocket":
            return
        accept = b64encode(sha1(headers[b"sec-websocket-key"] + GUID).digest())
        self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                         b"Upgrade: websocket\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        try:
            while frame := self.rfile.read(2):
                if len(frame) != 2 or not frame[1] & 128:
                    return
                length = frame[1] & 127
                if length > 125:
                    return
                mask = self.rfile.read(4)
                masked = self.rfile.read(length)
                message = bytes(value ^ mask[index % 4] for index, value in enumerate(masked))
                self.wfile.write(bytes([frame[0], length]) + message)
                if frame[0] == 0x88:
                    return
        except (ConnectionError, TimeoutError):
            pass


def open_tunnel(stack, port):
    connection = stack.enter_context(socket.create_connection(("127.0.0.1", port), 2))
    wire = stack.enter_context(connection.makefile("rb"))
    connection.sendall(b"GET /ws HTTP/1.1\r\nHost: compat.test\r\nConnection: Upgrade\r\n"
                       b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                       b"Sec-WebSocket-Key: " + KEY + b"\r\n\r\n")
    line, headers = read_headers(wire)
    return int(line.split()[1]), headers, connection, wire


def exchange(connection, wire, message, opcode=0x81):
    mask = b"1234"
    encoded = bytes(value ^ mask[index % 4] for index, value in enumerate(message))
    connection.sendall(bytes([opcode, 128 | len(message)]) + mask + encoded)
    assert wire.read(2) == bytes([opcode, len(message)])
    assert wire.read(len(message)) == message


class WebSocketLifecycle(unittest.TestCase):
    def test_upgrade_holds_and_releases_only_pool_slot(self):
        work = ROOT / "work/compatibility-tests"
        work.mkdir(parents=True, exist_ok=True)
        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work)))
            origin = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo))
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            stack.callback(origin.shutdown)
            port, admin = RUNNER.available_ports(2)
            proxy = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
            proxy["logs"]["enabled"] = False
            proxy["limits"].update(acquire_ms=120, stream_idle_ms=1500, websocket_max_ms=5000)
            proxy.update(listen=f"127.0.0.1:{port}", admin=f"127.0.0.1:{admin}", upstreams=[
                {"id": "ws", "address": f"127.0.0.1:{origin.server_address[1]}", "host": "origin.test",
                 "connections": 1, "idle_connections": 0, "isolation": "ws", "failure_backoff_ms": 100}
            ], routes=[{"id": "ws", "host": "compat.test", "path_prefix": "/ws", "upstreams": ["ws"]}])
            path = folder / "cauce.yaml"
            path.write_text(json.dumps({"version": 1, "proxy": proxy}))
            stack.enter_context(RUNNER.launch(BIN, [path], port, folder))
            with ExitStack() as first:
                status, headers, connection, wire = open_tunnel(first, port)
                self.assertEqual(status, 101)
                self.assertEqual(headers[b"sec-websocket-accept"], b64encode(sha1(KEY + GUID).digest()))
                exchange(connection, wire, b"initial")
                with ExitStack() as competitor:
                    self.assertEqual(open_tunnel(competitor, port)[0], 503)
                exchange(connection, wire, b"still-open")
                exchange(connection, wire, b"\x03\xe8", opcode=0x88)
            deadline = time.monotonic() + 2
            while True:
                with ExitStack() as replacement:
                    status, _, connection, wire = open_tunnel(replacement, port)
                    if status == 101:
                        exchange(connection, wire, b"replacement")
                        break
                self.assertLess(time.monotonic(), deadline)


if __name__ == "__main__":
    unittest.main(verbosity=2)
