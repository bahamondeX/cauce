#!/usr/bin/env python3
"""Real-socket Layer 4 regression and optional NGINX Stream differential."""
import contextlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
CAUCE = os.environ.get("CAUCE", str(ROOT / "target/debug/cauce"))
NGINX = os.environ.get("NGINX")
TOKEN = "stream-fixture-admin-token-local-only"
PREFIX = b"\r\n\r\n\x00\r\nQUIT\n"


def address(port, host="127.0.0.1"):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def free_port(family=socket.AF_INET, kind=socket.SOCK_STREAM):
    with socket.socket(family, kind) as sock:
        sock.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
        return sock.getsockname()[1]


def eventual(probe, seconds=3):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if probe():
                return
        except OSError:
            pass
        time.sleep(0.02)
    raise AssertionError("fixture did not reach expected state")


def tcp(port, host="127.0.0.1"):
    return socket.create_connection((host, port), timeout=2)


def recv_all(sock):
    data = bytearray()
    while chunk := sock.recv(64 << 10):
        data.extend(chunk)
    return bytes(data)


def send_half_close(port, data, host="127.0.0.1"):
    with tcp(port, host) as sock:
        sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)
        return recv_all(sock)


class Quiet:
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class ThreadTcp(Quiet, socketserver.ThreadingTCPServer):
    allow_reuse_address = True


class ThreadUnix(Quiet, socketserver.ThreadingUnixStreamServer):
    pass


class ThreadUdp(Quiet, socketserver.ThreadingUDPServer):
    pass


class HalfClose(socketserver.BaseRequestHandler):
    def handle(self):
        payload = recv_all(self.request)
        self.request.sendall(self.server.marker + payload)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while chunk := self.request.recv(8192):
            self.request.sendall(chunk)


class Slow(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.server.hold.wait(4)


class Udp(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        if packet == b"amplify":
            sock.sendto(b"!" * 48, self.client_address)
            return
        if packet == b"repeat":
            for _ in range(10):
                sock.sendto(packet, self.client_address)
            return
        if packet == b"loss":
            return
        if packet == b"first":
            time.sleep(0.15)
        sock.sendto(packet, self.client_address)


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        # One A question from an independent dig client. Echo its ID and question.
        end = packet.index(0, 12) + 5
        response = packet[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + packet[12:end]
        response += struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, bytes([192, 0, 2, 42]))
        sock.sendto(response, self.client_address)


class UnambiguousTls(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.context.wrap_socket(self.request, server_side=True) as tls:
            tls.sendall(self.server.marker)


def start_server(stack, base, handler, host="127.0.0.1", path=None, port=0):
    if ":" in host:
        base = type("IPv6Server", (base,), {"address_family": socket.AF_INET6})
    server = stack.enter_context(base(path if path else (host, port), handler))
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
    thread.start()
    stack.callback(thread.join)
    stack.callback(server.shutdown)
    return server


def start_process(stack, args, log, **kwargs):
    fd = stack.enter_context(open(log, "wb"))
    proc = subprocess.Popen(args, stdout=fd, stderr=fd, **kwargs)

    def stop():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    stack.callback(stop)
    return proc


def write_config(path, admin, extra):
    base = (ROOT / "examples/stream.toml").read_text().split("[[stream.upstreams]]", 1)[0]
    path.write_text(base.replace("127.0.0.1:9090", address(admin)).replace("shutdown_ms = 5000", "shutdown_ms = 600") + extra)


def group(name, *endpoints, balance="weighted_round_robin"):
    items = ", ".join("{" + endpoint + "}" for endpoint in endpoints)
    return f'\n[[stream.upstreams]]\nid = "{name}"\nbalance = "{balance}"\nendpoints = [{items}]\n'


def endpoint(port, host="127.0.0.1"):
    return f'address = "{address(port, host)}"'


def tcp_config(port, name, options="", host="127.0.0.1"):
    return f'\n[[stream.tcp]]\nlisten = "{address(port, host)}"\nupstream = "{name}"\n[stream.tcp.options]\n{options}\n'


def udp_config(port, name, options="", host="127.0.0.1"):
    return tcp_config(port, name, options, host).replace("stream.tcp", "stream.udp")


def tls_config(port, routes, default="default"):
    return f'''
[[stream.tls_passthrough]]
listen = "{address(port)}"
default_upstream = "{default}"
preread_timeout = "400ms"
preread_bytes = 2048
routes = {routes}
'''


def tls_client(port, name, context, fragment=False):
    with tcp(port) as transport:
        transport.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        conn = context.wrap_bio(incoming, outgoing, server_hostname=name)
        first = True
        while True:
            try:
                conn.do_handshake()
                transport.sendall(outgoing.read())
                break
            except ssl.SSLWantReadError:
                data = outgoing.read()
                if first and fragment:
                    original = data[5:]
                    assert len(original) == int.from_bytes(data[3:5], "big")
                    records = (data[:3] + len(payload).to_bytes(2, "big") + payload
                               for payload in (original[:11], original[11:42], original[42:]))
                    wire = b"".join(records)
                    for i in range(0, len(wire), 17):
                        transport.sendall(wire[i:i + 17])
                        time.sleep(0.001)
                else:
                    transport.sendall(data)
                first = False
                chunk = transport.recv(8192)
                if not chunk:
                    raise ConnectionError("TLS handshake ended early")
                incoming.write(chunk)
        while True:
            try:
                return conn.read()
            except ssl.SSLWantReadError:
                chunk = transport.recv(8192)
                if not chunk:
                    raise ConnectionError("TLS payload missing")
                incoming.write(chunk)


class StreamTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="c7-")))
        self.admin = free_port()
        self.config = self.tmp / "cauce.toml"

    def serve(self, config):
        write_config(self.config, self.admin, config)
        log = self.tmp / "cauce.log"
        proc = start_process(self.stack, [CAUCE, str(self.config)], log, env={**os.environ, "CAUCE_ADMIN_TOKEN": TOKEN})
        try:
            eventual(lambda: self.metric_text())
        except AssertionError:
            self.fail(log.read_text())
        return proc

    def metric_text(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.admin, timeout=1)
        try:
            conn.request("GET", "/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            return response.read().decode()
        finally:
            conn.close()

    def metric(self, label):
        return next(int(line.split()[1]) for line in self.metric_text().splitlines()
                    if line.startswith(f"cauce_{label} "))

    def udp(self, family=socket.AF_INET, ip=None):
        sock = self.stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        if ip:
            sock.bind((ip, 0))
        sock.settimeout(1)
        return sock

    def test_tcp_half_close_ipv6_unix(self):
        path = str(self.tmp / "echo.sock")
        server = start_server(self.stack, ThreadUnix, HalfClose, path=path)
        server.marker = b"after EOF:"
        proxy_port = free_port(socket.AF_INET6)
        self.serve(group("echo", f'unix = "{path}"') + tcp_config(proxy_port, "echo", host="::1"))
        payload = bytes(range(256)) * 4096
        self.assertEqual(send_half_close(proxy_port, payload, "::1"), server.marker + payload)

    def test_tcp_weighted_consistent_and_failure(self):
        a = start_server(self.stack, ThreadTcp, HalfClose)
        b = start_server(self.stack, ThreadTcp, HalfClose)
        a.marker, b.marker = b"A", b"B"
        weighted, sticky, failover = (free_port() for _ in range(3))
        bad = free_port()
        config = group("weights", endpoint(a.server_address[1]) + ", weight = 3", endpoint(b.server_address[1]))
        config += group("sticky", endpoint(a.server_address[1]), endpoint(b.server_address[1]), balance="consistent_hash")
        config += group("failure", endpoint(bad) + ", weight = 3", endpoint(b.server_address[1]))
        config += tcp_config(weighted, "weights") + tcp_config(sticky, "sticky") + tcp_config(failover, "failure")
        self.serve(config)
        values = [send_half_close(weighted, b"x") for _ in range(12)]
        self.assertEqual((values.count(b"Ax"), values.count(b"Bx")), (9, 3))
        self.assertEqual(len({send_half_close(sticky, b"x") for _ in range(6)}), 1)
        with self.assertRaises((ConnectionResetError, BrokenPipeError)):
            if send_half_close(failover, b"x") == b"":
                raise ConnectionResetError
        self.assertEqual(send_half_close(failover, b"x"), b"Bx")
        self.assertEqual(self.metric("tcp_upstream_failures_total"), 1)

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_weighted_least_connections(self):
        class Greeting(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.sendall(self.server.marker)
                recv_all(self.request)

        a, b = [start_server(self.stack, ThreadTcp, Greeting) for _ in range(2)]
        a.marker, b.marker = b"A", b"B"
        a_port, b_port = a.server_address[1], b.server_address[1]
        cauce_port, nginx_port = free_port(), free_port()
        config = group("least", endpoint(a_port) + ", weight = 2",
                       endpoint(b_port), balance="least_connections")
        self.serve(config + tcp_config(cauce_port, "least", 'idle_timeout = "5s"'))
        reference = self.tmp / "least.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "least.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    upstream least {{
        least_conn;
        server 127.0.0.1:{a_port} weight=2;
        server 127.0.0.1:{b_port};
    }}
    server {{ listen 127.0.0.1:{nginx_port}; proxy_pass least; }}
}}
""")
        log = self.tmp / "least.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference),
                                   "-e", "stderr"], log)
        try:
            eventual(lambda: "nginx/1.30.8" in log.read_text())
        except AssertionError:
            self.fail(log.read_text())
        for port in (cauce_port, nginx_port):
            with contextlib.ExitStack() as sessions:
                held = [sessions.enter_context(tcp(port)) for _ in range(3)]
                # Connects can be scheduled out of order. The weight ratio
                # still assigns two outstanding sessions to A and one to B.
                self.assertCountEqual([client.recv(1) for client in held], [b"A", b"A", b"B"])
        eventual(lambda: self.metric("tcp_sessions_active") == 0)
        with tcp(cauce_port) as client:
            self.assertIn(client.recv(1), (b"A", b"B"))

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_directional_tcp_rates(self):
        origin = start_server(self.stack, ThreadTcp, HalfClose)
        origin.marker = b""
        origin_port = origin.server_address[1]
        upload, download, deadline, nginx_upload, nginx_download = (free_port() for _ in range(5))
        config = group("rate", endpoint(origin_port))
        config += tcp_config(upload, "rate", "upload_rate = 1024")
        config += tcp_config(download, "rate", "download_rate = 1024")
        config += tcp_config(deadline, "rate", 'upload_rate = 1024\nsession_timeout = "250ms"')
        self.serve(config)
        reference = self.tmp / "rate.conf"
        servers = "".join(
            f"""server {{
    listen 127.0.0.1:{port};
    proxy_pass 127.0.0.1:{origin_port};
    proxy_half_close on;
    proxy_{direction}_rate 1024;
}}
"""
            for port, direction in ((nginx_upload, "upload"), (nginx_download, "download"))
        )
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "rate.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{ {servers} }}
""")
        log = self.tmp / "rate.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference),
                                   "-e", "stderr"], log)
        try:
            eventual(lambda: "nginx/1.30.8" in log.read_text())
        except AssertionError:
            self.fail(log.read_text())
        payload = bytes(range(256)) * 6
        for port in (upload, download, nginx_upload, nginx_download):
            started = time.monotonic()
            self.assertEqual(send_half_close(port, payload), payload)
            self.assertGreaterEqual(time.monotonic() - started, 0.85)
        started = time.monotonic()
        self.assertEqual(send_half_close(deadline, payload), b"")
        self.assertLess(time.monotonic() - started, 0.9)

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_udp_rate_datagram_integrity(self):
        origin = start_server(self.stack, socketserver.UDPServer, Udp)
        origin_port = origin.server_address[1]
        upload, download, nginx_upload, nginx_download = (
            free_port(kind=socket.SOCK_DGRAM) for _ in range(4)
        )
        config = group("rate", endpoint(origin_port))
        config += udp_config(upload, "rate", "upload_rate = 512")
        config += udp_config(download, "rate", "download_rate = 512")
        self.serve(config)
        reference = self.tmp / "udp-rate.conf"
        servers = "".join(
            f"""server {{
    listen 127.0.0.1:{port} udp;
    proxy_pass 127.0.0.1:{origin_port};
    proxy_responses 2;
    proxy_{direction}_rate 512;
}}
"""
            for port, direction in ((nginx_upload, "upload"), (nginx_download, "download"))
        )
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "udp-rate.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{ {servers} }}
""")
        log = self.tmp / "udp-rate.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference),
                                   "-e", "stderr"], log)
        try:
            eventual(lambda: "nginx/1.30.8" in log.read_text())
        except AssertionError:
            self.fail(log.read_text())
        packets = (b"a" * 1024, b"b" * 1024)
        for case, port in (("cauce_upload", upload), ("cauce_download", download),
                           ("nginx_upload", nginx_upload), ("nginx_download", nginx_download)):
            with self.subTest(case=case):
                client = self.udp()
                client.settimeout(3)
                client.sendto(packets[0], ("127.0.0.1", port))
                self.assertEqual(client.recv(2048), packets[0])
                started = time.monotonic()
                client.sendto(packets[1], ("127.0.0.1", port))
                if port == nginx_upload:
                    # The reference's shared UDP socket discards a datagram
                    # that arrives while its read handler is rate-delayed.
                    client.settimeout(2.3)
                    with self.assertRaises(socket.timeout):
                        client.recv(2048)
                    client.sendto(packets[1], ("127.0.0.1", port))
                    self.assertEqual(client.recv(2048), packets[1])
                else:
                    self.assertEqual(client.recv(2048), packets[1])
                    self.assertGreaterEqual(time.monotonic() - started, 1.8)

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_udp_idle_timeout_reopens_same_client_tuple(self):
        class ObservedEcho(socketserver.BaseRequestHandler):
            def handle(self):
                packet, sock = self.request
                self.server.peers[packet] = self.client_address
                sock.sendto(packet, self.client_address)

        origin = start_server(self.stack, ThreadUdp, ObservedEcho)
        origin.peers = {}
        local, reference_port = (free_port(kind=socket.SOCK_DGRAM) for _ in range(2))
        self.serve(group("idle", endpoint(origin.server_address[1]))
                   + udp_config(local, "idle", 'idle_timeout = "1s"'))
        reference = self.tmp / "udp-idle.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "udp-idle.pid"};
error_log stderr info;
events {{ worker_connections 32; }}
stream {{
    server {{
        listen 127.0.0.1:{reference_port} udp;
        proxy_pass 127.0.0.1:{origin.server_address[1]};
        proxy_timeout 1s;
    }}
}}
""")
        log = self.tmp / "udp-idle.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference), "-e", "stderr"], log)
        eventual(lambda: "nginx/1.30.8" in log.read_text())
        for engine, port in (("cauce", local), ("nginx", reference_port)):
            client = self.udp(ip="127.0.0.1")
            client.settimeout(.75)
            client.connect(("127.0.0.1", port))
            client_tuple = client.getsockname()
            first, second, third = (f"{engine}-{i}".encode() for i in range(3))

            def exchange(packet):
                client.send(packet)
                self.assertEqual(client.recv(128), packet)

            exchange(first)
            exchange(second)
            self.assertEqual(origin.peers[first], origin.peers[second])
            if engine == "cauce":
                self.assertEqual(self.metric("udp_sessions_active"), 1)
                eventual(lambda: self.metric("udp_sessions_active") == 0)
                witness = "udp_sessions_active:1->0"
            else:
                self.assertNotIn("udp timed out", log.read_text())
                eventual(lambda: "udp timed out, packets from/to client:2/2" in log.read_text())
                witness = "udp timed out:2/2"
            exchange(third)
            self.assertEqual(client.getsockname(), client_tuple)
            if engine == "cauce":
                self.assertEqual(self.metric("udp_sessions_active"), 1)
            else:
                eventual(lambda: "udp timed out, packets from/to client:1/1" in log.read_text())
            print(json.dumps({"engine": engine, "idle_timeout_ms": 1000,
                              "reused_before_idle": True, "expiry_witness": witness,
                              "same_client_tuple": True, "reopened_after_idle": True,
                              "echo_datagrams": [packet.decode() for packet in (first, second, third)]}))
        self.assertEqual(len(origin.peers), 6)

    def test_udp_weighted_least_connections(self):
        class Tagged(socketserver.BaseRequestHandler):
            def handle(self):
                payload, upstream = self.request
                upstream.sendto(self.server.marker + payload, self.client_address)

        a, b = [start_server(self.stack, ThreadUdp, Tagged) for _ in range(2)]
        a.marker, b.marker = b"A", b"B"
        port = free_port(kind=socket.SOCK_DGRAM)
        config = group("least", endpoint(a.server_address[1]) + ", weight = 2",
                       endpoint(b.server_address[1]), balance="least_connections")
        self.serve(config + udp_config(port, "least", 'idle_timeout = "500ms"'))
        clients = [self.udp() for _ in range(3)]
        for client, expected in zip(clients, (b"A", b"B", b"A")):
            client.sendto(b"x", ("127.0.0.1", port))
            self.assertEqual(client.recv(16), expected + b"x")
        self.assertEqual(self.metric("udp_sessions_active"), 3)
        eventual(lambda: self.metric("udp_sessions_active") == 0)
        clients[0].sendto(b"x", ("127.0.0.1", port))
        self.assertEqual(clients[0].recv(16), b"Bx")

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_backup_upstreams(self):
        primary, backup = [start_server(self.stack, ThreadTcp, HalfClose) for _ in range(2)]
        primary.marker, backup.marker = b"primary:", b"backup:"
        primary_port, backup_port = primary.server_address[1], backup.server_address[1]
        offline, cauce_live, cauce_offline, nginx_live, nginx_offline = (free_port() for _ in range(5))
        reserve = endpoint(backup_port) + ", backup = true, weight = 100"
        config = group("live", reserve, endpoint(primary_port))
        config += group("offline", reserve, endpoint(offline))
        config += tcp_config(cauce_live, "live", "connect_attempts = 2")
        config += tcp_config(cauce_offline, "offline", "connect_attempts = 2")
        self.serve(config)
        reference = self.tmp / "backup.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "backup.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    upstream live {{
        server 127.0.0.1:{backup_port} backup weight=100;
        server 127.0.0.1:{primary_port};
    }}
    upstream offline {{
        server 127.0.0.1:{backup_port} backup weight=100;
        server 127.0.0.1:{offline};
    }}
    server {{ listen 127.0.0.1:{nginx_live}; proxy_pass live; proxy_half_close on; }}
    server {{ listen 127.0.0.1:{nginx_offline}; proxy_pass offline; proxy_half_close on; }}
}}
""")
        log = self.tmp / "backup.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference),
                                   "-e", "stderr"], log)
        try:
            eventual(lambda: send_half_close(nginx_live, b"ready") == b"primary:ready")
        except AssertionError:
            self.fail(log.read_text())
        for port in (cauce_live, nginx_live):
            self.assertEqual(send_half_close(port, b"request"), b"primary:request")
        for port in (cauce_offline, nginx_offline):
            self.assertEqual(send_half_close(port, b"request"), b"backup:request")
        self.assertEqual(self.metric("tcp_upstream_failures_total"), 1)
        self.assertIn(f"127.0.0.1:{offline}", log.read_text())

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_stream_access_rules(self):
        origin = start_server(self.stack, ThreadTcp, HalfClose)
        origin.marker = b"upstream:"
        origin_port = origin.server_address[1]
        inherited, override, fallback, nginx_inherited, nginx_override, nginx_fallback = (
            free_port() for _ in range(6)
        )
        config = '[stream]\naccess = [{ allow = false, source = "127.0.0.0/8" }, { allow = true, source = "all" }]\n'
        config += group("access", endpoint(origin_port))
        config += tcp_config(inherited, "access")
        config += tcp_config(override, "access",
                             'access = [{ allow = true, source = "127.0.0.1" }, { allow = false, source = "all" }]')
        config += tcp_config(fallback, "access", 'access = [{ allow = false, source = "192.0.2.0/24" }]')
        self.serve(config)
        reference = self.tmp / "access.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "access.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    deny 127.0.0.0/8;
    allow all;
    server {{ listen 127.0.0.1:{nginx_inherited}; proxy_pass 127.0.0.1:{origin_port}; }}
    server {{
        listen 127.0.0.1:{nginx_override};
        allow 127.0.0.1;
        deny all;
        proxy_pass 127.0.0.1:{origin_port};
        proxy_half_close on;
    }}
    server {{
        listen 127.0.0.1:{nginx_fallback};
        deny 192.0.2.0/24;
        proxy_pass 127.0.0.1:{origin_port};
        proxy_half_close on;
    }}
}}
""")
        log = self.tmp / "access.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference),
                                   "-e", "stderr"], log)
        try:
            eventual(lambda: "nginx/1.30.8" in log.read_text())
        except AssertionError:
            self.fail(log.read_text())
        for port in (inherited, nginx_inherited):
            with tcp(port) as client:
                self.assertEqual(client.recv(1), b"")
        for port in (override, fallback, nginx_override, nginx_fallback):
            self.assertEqual(send_half_close(port, b"request"), b"upstream:request")

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_stream_static_return(self):
        plain, empty, reference_plain, reference_empty = (free_port() for _ in range(4))
        config = (f'[[stream.tcp]]\nlisten = "{address(plain)}"\nreturn_text = "hello\\r\\n"\n'
                  f'[[stream.tcp]]\nlisten = "{address(empty)}"\nreturn_text = ""\n')
        self.serve(config)
        reference = self.tmp / "return.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "return.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    server {{ listen 127.0.0.1:{reference_plain}; return "hello\\r\\n"; }}
    server {{ listen 127.0.0.1:{reference_empty}; return ""; }}
}}
""")
        log = self.tmp / "return.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference), "-e", "stderr"], log)
        try:
            eventual(lambda: "nginx/1.30.8" in log.read_text())
        except AssertionError:
            self.fail(log.read_text())
        for port, payload in ((plain, b"hello\r\n"), (reference_plain, b"hello\r\n"),
                              (empty, b""), (reference_empty, b"")):
            with tcp(port) as client:
                self.assertEqual(recv_all(client), payload)

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_stream_realip_return_variables(self):
        local, reference_port, untrusted = (free_port() for _ in range(3))
        expression = ("${remote_addr}:$remote_port|${realip_remote_addr}:$realip_remote_port"
                      "|$server_addr|$proxy_protocol_addr:$proxy_protocol_port")
        config = ""
        for port, trusted in ((local, "127.0.0.1/32"), (untrusted, "192.0.2.0/24")):
            config += f'''
[[stream.tcp]]
listen = "{address(port)}"
return_expression = "{expression}"
[stream.tcp.options]
proxy_in = {{ trusted_peers = ["{trusted}"] }}
'''
        self.serve(config)
        reference = self.tmp / "realip-return.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "realip-return.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    server {{
        listen 127.0.0.1:{reference_port} proxy_protocol;
        set_real_ip_from 127.0.0.1;
        return "{expression}";
    }}
}}
""")
        log = self.tmp / "realip-return.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference), "-e", "stderr"], log)
        try:
            eventual(lambda: "nginx/1.30.8" in log.read_text())
        except AssertionError:
            self.fail(log.read_text())
        for port in (local, reference_port):
            with tcp(port) as client:
                socket_port = client.getsockname()[1]
                client.sendall(f"PROXY TCP4 192.0.2.1 198.51.100.1 5050 {port}\r\n".encode())
                expected = f"192.0.2.1:5050|127.0.0.1:{socket_port}|127.0.0.1|192.0.2.1:5050"
                self.assertEqual(recv_all(client), expected.encode())
            with tcp(port) as client:
                socket_port = client.getsockname()[1]
                client.sendall(b"PROXY UNKNOWN\r\n")
                expected = f"127.0.0.1:{socket_port}|127.0.0.1:{socket_port}|127.0.0.1|:"
                self.assertEqual(recv_all(client), expected.encode())
        with tcp(untrusted) as client:
            self.assertEqual(client.recv(1), b"")

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_stream_access_gates_chained_map_return(self):
        allowed, denied, reference_allowed, reference_denied = (free_port() for _ in range(4))
        maps = """
[stream.maps.classification]
source = "$remote_addr"
default = "remote"
entries = [{ key = "127.0.0.1", value = "local" }]

[stream.maps.tier]
source = "$classification"
default = "other"
entries = [{ key = "local", value = "trusted:$classification" }]
"""
        config = '[stream]\naccess = [{ allow = false, source = "all" }]\n' + maps
        for listen in (allowed, denied):
            config += f"""
[[stream.tcp]]
listen = "{address(listen)}"
return_expression = "tier:$tier"
"""
            if listen == allowed:
                config += '[stream.tcp.options]\naccess = [{ allow = true, source = "127.0.0.1" }, { allow = false, source = "all" }]\n'
        self.serve(config)

        reference = self.tmp / "map-access-return.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "map-access-return.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    deny all;
    map $remote_addr $classification {{ default remote; 127.0.0.1 local; }}
    map $classification $tier {{ default other; local "trusted:$classification"; }}
    server {{
        listen 127.0.0.1:{reference_allowed};
        allow 127.0.0.1;
        deny all;
        return "tier:$tier";
    }}
    server {{ listen 127.0.0.1:{reference_denied}; return "tier:$tier"; }}
}}
""")
        log = self.tmp / "map-access-return.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference), "-e", "stderr"], log)
        eventual(lambda: "nginx/1.30.8" in log.read_text())
        for engine, positive, negative in (("cauce", allowed, denied),
                                           ("nginx", reference_allowed, reference_denied)):
            with socket.create_connection(("127.0.0.1", positive), timeout=2) as client:
                returned = recv_all(client)
                self.assertEqual(returned, b"tier:trusted:local")
            with socket.create_connection(("127.0.0.1", negative), timeout=2) as client:
                absent = recv_all(client)
                self.assertEqual(absent, b"")
            print(json.dumps({"engine": engine, "allowed_return": returned.decode(),
                              "denied_return": absent.decode(), "denied_orderly_eof": True}))

    def test_stream_map_chain_and_configuration_rejections(self):
        local = free_port()
        listener = f"""
[[stream.tcp]]
listen = "{address(local)}"
return_expression = "tier:$tier"
"""
        valid = """
[stream.maps.tier]
source = "$classification"
default = "other"
entries = [{ key = "local", value = "trusted:$classification" }]
[stream.maps.classification]
source = "$remote_addr"
default = "remote"
entries = [{ key = "127.0.0.1", value = "local" }]
"""
        self.serve(valid + listener)
        self.assertEqual(send_half_close(local, b""), b"tier:trusted:local")

        nodes = []
        for index in range(13):
            source = f"$m{index + 1:02d}" if index < 12 else "$remote_addr"
            nodes.append(f'\n[stream.maps.m{index:02d}]\nsource = "{source}"\nentries = []\n')
        too_deep = "".join(nodes)
        for maps, expected in (
            (valid.replace('value = "local"', 'value = "$tier"'), "Stream map dependency cycle"),
            (valid.replace('source = "$classification"', 'source = "$missing"'), "undefined Stream variable"),
            (too_deep, "Stream map dependency depth exceeded"),
        ):
            with self.subTest(expected=expected):
                rejected = self.tmp / "rejected.toml"
                write_config(rejected, self.admin, maps + listener)
                result = subprocess.run([CAUCE, "check", rejected], capture_output=True, text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)

        if NGINX:
            reference_port = free_port()
            reference = self.tmp / "chain.conf"
            reference.write_text(f"""daemon off; master_process off;
pid {self.tmp / "chain.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    map $remote_addr $classification {{ default remote; 127.0.0.1 local; }}
    map $classification $tier {{ default other; local "trusted:$classification"; }}
    server {{ listen 127.0.0.1:{reference_port}; return "tier:$tier"; }}
}}
""")
            log = self.tmp / "chain.log"
            start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference), "-e", "stderr"], log)
            eventual(lambda: "nginx/1.30.8" in log.read_text())
            self.assertEqual(send_half_close(reference_port, b""), b"tier:trusted:local")
            print("Cauce and NGINX OSS 1.30.8 returned the exact chained map value")

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_stream_map_match_precedence(self):
        local, reference_port = free_port(), free_port()
        self.serve(f'''
[stream.maps.class]
source = "$remote_addr"
default = "other"
entries = [
    {{ key = "192.0.2.1", value = "exact:$remote_port" }},
    {{ key = "^192[.]0[.]2[.]", match = "regex", value = "first" }},
    {{ key = "^192", match = "regex", value = "second" }},
]
[stream.maps.host_match]
source = "${{remote_addr}}.CLIENT.TEST."
hostnames = true
default = "other"
entries = [
    {{ key = "192.0.2.1.client.test", value = "exact" }},
    {{ key = "*.2.client.test", value = "long" }},
    {{ key = "*.client.test", value = "short" }},
]
[[stream.tcp]]
listen = "{address(local)}"
return_expression = "$class|$host_match|$class"
[stream.tcp.options]
proxy_in = {{ trusted_peers = ["127.0.0.1/32"] }}
''')
        reference = self.tmp / "map.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "map.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    map $remote_addr $class {{
        default other;
        192.0.2.1 "exact:$remote_port";
        ~^192[.]0[.]2[.] first;
        ~^192 second;
    }}
    map "${{remote_addr}}.CLIENT.TEST." $host_match {{
        hostnames;
        default other;
        192.0.2.1.client.test exact;
        *.2.client.test long;
        *.client.test short;
    }}
    server {{
        listen 127.0.0.1:{reference_port} proxy_protocol;
        set_real_ip_from 127.0.0.1;
        return "$class|$host_match|$class";
    }}
}}
""")
        log = self.tmp / "map.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference), "-e", "stderr"], log)
        try:
            eventual(lambda: "nginx/1.30.8" in log.read_text())
        except AssertionError:
            self.fail(log.read_text())
        for port in (local, reference_port):
            for source, expected in (("192.0.2.1", b"exact:5050|exact|exact:5050"),
                                     ("192.0.2.2", b"first|long|first"),
                                     ("198.51.100.1", b"other|short|other")):
                header = f"PROXY TCP4 {source} 127.0.0.1 5050 {port}\r\n".encode()
                self.assertEqual(send_half_close(port, header), expected)

    def test_stream_return_respects_trusted_proxy_access(self):
        port = free_port()
        self.serve(f'''
[[stream.tcp]]
listen = "{address(port)}"
return_text = "hello"
[stream.tcp.options]
proxy_in = {{ trusted_peers = ["127.0.0.1/32"] }}
access = [{{ allow = true, source = "192.0.2.0/24" }}, {{ allow = false, source = "all" }}]
''')
        for source, response in (("192.0.2.1", b"hello"), ("198.51.100.1", b"")):
            header = f"PROXY TCP4 {source} 127.0.0.1 5000 {port}\r\n".encode()
            self.assertEqual(send_half_close(port, header), response)
        self.assertEqual(self.metric("tcp_sessions_rejected_total"), 1)

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_stream_limit_conn_zone_across_listeners(self):
        origin = start_server(self.stack, ThreadTcp, Echo)
        origin_port = origin.server_address[1]
        cauce_a, cauce_b, nginx_a, nginx_b = (free_port() for _ in range(4))
        config = '[stream]\nlimit_conn_zones = ["peer"]\nlimit_conn = [{ zone = "peer", connections = 1 }]\n'
        config += group("echo", endpoint(origin_port))
        config += tcp_config(cauce_a, "echo") + tcp_config(cauce_b, "echo")
        self.serve(config)
        reference = self.tmp / "limit.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "limit.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    limit_conn_zone $binary_remote_addr zone=peer:1m;
    limit_conn peer 1;
    server {{ listen 127.0.0.1:{nginx_a}; proxy_pass 127.0.0.1:{origin_port}; proxy_half_close on; }}
    server {{ listen 127.0.0.1:{nginx_b}; proxy_pass 127.0.0.1:{origin_port}; proxy_half_close on; }}
}}
""")
        log = self.tmp / "limit.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference), "-e", "stderr"], log)
        try:
            eventual(lambda: "nginx/1.30.8" in log.read_text())
        except AssertionError:
            self.fail(log.read_text())
        for implementation, first, other in (
            ("Cauce", cauce_a, cauce_b), ("NGINX", nginx_a, nginx_b),
        ):
            with self.subTest(implementation=implementation):
                with tcp(first) as held:
                    held.sendall(b"x")
                    self.assertEqual(held.recv(1), b"x")
                    with tcp(other) as denied:
                        self.assertEqual(denied.recv(1), b"")
                    held.sendall(b"y")
                    self.assertEqual(held.recv(1), b"y")
                eventual(lambda: send_half_close(other, b"recovered") == b"recovered")

    def test_stream_limit_conn_retains_tcp_udp_and_proxy_keys(self):
        origin = start_server(self.stack, ThreadTcp, Echo)
        udp_origin = start_server(self.stack, ThreadUdp, Udp)
        raw, proxy = (free_port() for _ in range(2))
        datagram = free_port(kind=socket.SOCK_DGRAM)
        config = '[stream]\nlimit_conn_zones = ["peer"]\nlimit_conn = [{ zone = "peer", connections = 1 }]\n'
        config += group("tcp", endpoint(origin.server_address[1]))
        config += group("udp", endpoint(udp_origin.server_address[1]))
        config += tcp_config(raw, "tcp")
        config += tcp_config(proxy, "tcp", 'proxy_in = { trusted_peers = ["127.0.0.1/32"] }')
        config += udp_config(datagram, "udp", 'idle_timeout = "400ms"')
        proc = self.serve(config)
        client = self.udp()
        client.settimeout(0.15)

        def udp_probe():
            client.sendto(b"x", ("127.0.0.1", datagram))
            return client.recv(1) == b"x"

        with tcp(raw) as held:
            held.sendall(b"x")
            self.assertEqual(held.recv(1), b"x")
            with self.assertRaises(socket.timeout):
                udp_probe()
            header = f"PROXY TCP4 192.0.2.1 127.0.0.1 5000 {proxy}\r\n".encode()
            self.assertEqual(send_half_close(proxy, header + b"forwarded"), b"forwarded")
            proc.send_signal(signal.SIGHUP)
            eventual(lambda: '"config_version":2' in (self.tmp / "cauce.log").read_text())
            with tcp(raw) as denied:
                self.assertEqual(denied.recv(1), b"")
            held.sendall(b"x")
            self.assertEqual(held.recv(1), b"x")
        eventual(udp_probe)
        with tcp(raw) as denied:
            self.assertEqual(denied.recv(1), b"")
        eventual(lambda: self.metric("udp_sessions_active") == 0)
        self.assertEqual(send_half_close(raw, b"released"), b"released")

    def test_stream_session_logging_counts_bytes_and_respects_disable(self):
        origin = start_server(self.stack, ThreadTcp, Echo)
        datagrams = start_server(self.stack, ThreadUdp, Udp)
        plain, proxy, quiet = (free_port() for _ in range(3))
        udp = free_port(kind=socket.SOCK_DGRAM)
        spec = "[stream]\nsession_log = true\n"
        spec += group("tcp", endpoint(origin.server_address[1]))
        spec += group("udp", endpoint(datagrams.server_address[1]))
        spec += tcp_config(plain, "tcp")
        spec += tcp_config(proxy, "tcp", '''
idle_timeout = "250ms"
proxy_in = { trusted_peers = ["127.0.0.1/32"] }
''')
        spec += tcp_config(quiet, "tcp", "session_log = false")
        spec += udp_config(udp, "udp", 'idle_timeout = "250ms"')
        self.serve(spec)
        payload = b"fixture-private-payload"
        self.assertEqual(send_half_close(plain, payload), payload)
        self.assertEqual(send_half_close(quiet, payload), payload)
        with tcp(proxy) as client, client.makefile("rb") as response:
            physical_port = client.getsockname()[1]
            header = f"PROXY TCP4 192.0.2.1 127.0.0.1 5000 {proxy}\r\n".encode()
            client.sendall(header + payload)
            self.assertEqual(response.read(len(payload)), payload)
            self.assertEqual(response.read(1), b"")
        client = self.udp()
        client.sendto(payload, ("127.0.0.1", udp))
        self.assertEqual(client.recv(64), payload)
        log = self.tmp / "cauce.log"

        def events():
            return [json.loads(line) for line in log.read_text().splitlines()
                    if '"event":"stream_session"' in line and line.endswith("}")]

        eventual(lambda: len(events()) >= 3)
        events_by_port = {event["listener"]: event for event in events()}
        self.assertEqual(set(events_by_port), {address(plain), address(proxy), address(udp)})
        for event in events_by_port.values():
            self.assertEqual((event["upload_bytes"], event["download_bytes"]), (len(payload),) * 2)
        timed_out = events_by_port[address(proxy)]
        self.assertEqual(timed_out["outcome"], "failed")
        self.assertEqual(timed_out["socket_peer"], address(physical_port))
        self.assertEqual(timed_out["client"], "192.0.2.1:5000")
        self.assertEqual(events_by_port[address(udp)]["protocol"], "udp")
        self.assertNotIn(payload.decode(), log.read_text())
        self.assertEqual(self.metric("tcp_log_dropped_total"), 0)

        if NGINX:
            port = free_port()
            reference, output = self.tmp / "log.conf", self.tmp / "nginx-access.log"
            reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "log.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    log_format byte_counts '$bytes_received $bytes_sent';
    access_log {output} byte_counts;
    server {{
        listen 127.0.0.1:{port};
        proxy_pass 127.0.0.1:{origin.server_address[1]};
        proxy_half_close on;
    }}
}}
""")
            reference_log = self.tmp / "log-stderr"
            start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference),
                                       "-e", "stderr"], reference_log)
            try:
                eventual(lambda: "nginx/1.30.8" in reference_log.read_text())
            except AssertionError:
                self.fail(reference_log.read_text())
            self.assertEqual(send_half_close(port, payload), payload)
            expected = f"{len(payload)} {len(payload)}\n"
            eventual(lambda: output.read_text() == expected)

    def test_stream_access_uses_trusted_proxy_and_udp_peer(self):
        origin = start_server(self.stack, ThreadTcp, HalfClose)
        origin.marker = b"upstream:"
        datagram = start_server(self.stack, ThreadUdp, Udp)
        proxy = free_port()
        udp_denied, udp_allowed = (free_port(kind=socket.SOCK_DGRAM) for _ in range(2))
        config = group("tcp", endpoint(origin.server_address[1]))
        config += group("udp", endpoint(datagram.server_address[1]))
        config += tcp_config(proxy, "tcp", '''
proxy_in = { trusted_peers = ["127.0.0.1/32"] }
access = [{ allow = true, source = "192.0.2.0/24" }, { allow = false, source = "all" }]
''')
        config += udp_config(udp_denied, "udp", 'access = [{ allow = false, source = "127.0.0.1" }]')
        config += udp_config(udp_allowed, "udp", 'access = [{ allow = false, source = "192.0.2.0/24" }]')
        self.serve(config)
        for source, response in (("192.0.2.1", b"upstream:request"), ("198.51.100.1", b"")):
            header = f"PROXY TCP4 {source} 127.0.0.1 5000 {proxy}\r\n".encode()
            self.assertEqual(send_half_close(proxy, header + (b"request" if response else b"")), response)
        client = self.udp()
        client.settimeout(0.2)
        client.sendto(b"request", ("127.0.0.1", udp_denied))
        with self.assertRaises(socket.timeout):
            client.recv(32)
        client.sendto(b"request", ("127.0.0.1", udp_allowed))
        self.assertEqual(client.recv(32), b"request")
        self.assertEqual(self.metric("udp_sessions_rejected_total"), 1)

    def test_active_tcp_health_recovery_and_retained_disable(self):
        class HealthOrigin(HalfClose):
            def handle(self):
                self.server.accepts.append(1)
                super().handle()

        backup = start_server(self.stack, ThreadTcp, HealthOrigin)
        backup.marker, backup.accepts = b"backup:", []
        primary_port, listener = free_port(), free_port()
        spec = group("health", endpoint(primary_port),
                     endpoint(backup.server_address[1]) + ", backup = true")
        listener_spec = tcp_config(listener, "health", "max_sessions = 3")
        config = spec + ('active_health = { interval_ms = "100ms", timeout_ms = "40ms", '
                         'failures = 2, successes = 2 }\n') + listener_spec
        proc = self.serve(config)
        eventual(lambda: len(backup.accepts) >= 4)
        self.assertEqual(send_half_close(listener, b"down"), b"backup:down")
        self.assertEqual(self.metric("tcp_upstream_failures_total"), 0)

        primary = start_server(self.stack, ThreadTcp, HealthOrigin, port=primary_port)
        primary.marker, primary.accepts = b"primary:", []
        eventual(lambda: len(primary.accepts) >= 3)
        self.assertEqual(send_half_close(listener, b"up"), b"primary:up")
        eventual(lambda: self.metric("tcp_sessions_active") == 0)
        with contextlib.ExitStack() as storm:
            for _ in range(32):
                storm.enter_context(tcp(listener))
            eventual(lambda: self.metric("tcp_sessions_rejected_total") == 29)
            self.assertEqual(self.metric("tcp_sessions_active"), 3)
        eventual(lambda: self.metric("tcp_sessions_active") == 0)

        write_config(self.config, self.admin, spec + listener_spec)
        proc.send_signal(signal.SIGHUP)
        eventual(lambda: '"config_version":2' in (self.tmp / "cauce.log").read_text())
        self.assertEqual(send_half_close(listener, b"reload"), b"primary:reload")
        time.sleep(0.18)
        accepts = (len(primary.accepts), len(backup.accepts))
        time.sleep(0.35)
        self.assertEqual((len(primary.accepts), len(backup.accepts)), accepts)

    def test_preconnect_failover_does_not_replay_after_transmission(self):
        class DropAfterRead(socketserver.BaseRequestHandler):
            def handle(self):
                received.append(self.request.recv(128))

        received = []
        backup = start_server(self.stack, ThreadTcp, HalfClose)
        backup.marker = b"backup:"
        initial = start_server(self.stack, ThreadTcp, DropAfterRead)
        offline = free_port()
        recovery, unsafe = free_port(), free_port()
        config = group("recover", endpoint(offline), endpoint(backup.server_address[1]))
        config += group("established", endpoint(initial.server_address[1]), endpoint(backup.server_address[1]))
        config += tcp_config(recovery, "recover", 'connect_attempts = 2')
        config += tcp_config(unsafe, "established", 'connect_attempts = 2')
        self.serve(config)
        self.assertEqual(send_half_close(recovery, b"x"), b"backup:x")
        self.assertEqual(self.metric("tcp_upstream_failures_total"), 1)
        self.assertEqual(send_half_close(unsafe, b"once"), b"")
        self.assertEqual(received, [b"once"])

    def test_connection_breaker_recovers_after_origin_returns(self):
        offline, listener = free_port(), free_port()
        config = group("recover", endpoint(offline)).replace(
            'balance = "weighted_round_robin"',
            'balance = "weighted_round_robin"\n'
            'connect_resilience = { failures = 1, backoff_ms = "1200ms", max_backoff_ms = "2400ms" }',
        )
        self.serve(config + tcp_config(listener, "recover"))

        def unavailable(payload):
            try:
                self.assertEqual(send_half_close(listener, payload), b"")
            except (ConnectionResetError, BrokenPipeError):
                pass

        unavailable(b"first")
        self.assertEqual(self.metric("tcp_upstream_failures_total"), 1)
        origin = start_server(self.stack, ThreadTcp, HalfClose, port=offline)
        origin.marker = b"recovered:"
        unavailable(b"backoff")
        self.assertEqual(self.metric("tcp_upstream_failures_total"), 1)
        time.sleep(1.25)
        self.assertEqual(send_half_close(listener, b"new"), b"recovered:new")

    def test_tcp_backpressure_and_cancellation(self):
        server = start_server(self.stack, ThreadTcp, Slow)
        server.hold = threading.Event()
        port = free_port()
        opts = 'idle_timeout = "250ms"\nsession_timeout = "2s"\nsend_buffer_bytes = 4096\nreceive_buffer_bytes = 4096\nmax_sessions = 1'
        self.serve(group("slow", endpoint(server.server_address[1])) + tcp_config(port, "slow", opts))
        with tcp(port) as client:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
            client.setblocking(False)
            count = 0
            with self.assertRaises(BlockingIOError):
                while count < 16 << 20:
                    count += client.send(b" " * 65536)
            self.assertLess(count, 16 << 20)
            eventual(lambda: self.metric("tcp_sessions_active") == 1)
            with tcp(port):
                eventual(lambda: self.metric("tcp_sessions_rejected_total") == 1)
        # The origin never reads. The idle deadline releases the admission slot.
        eventual(lambda: self.metric("tcp_sessions_active") == 0)
        server.hold.set()

    def test_tcp_absolute_deadline_and_graceful_drain(self):
        backend = start_server(self.stack, ThreadTcp, Echo)
        port = free_port()
        initial = group("echo", endpoint(backend.server_address[1])) + tcp_config(
            port, "echo", 'idle_timeout = "300ms"\nsession_timeout = "550ms"')
        proc = self.serve(initial)
        with tcp(port) as session:
            for _ in range(3):
                session.sendall(b"x")
                self.assertEqual(session.recv(1), b"x")
                time.sleep(0.13)
            session.sendall(b"x")
            self.assertEqual(session.recv(1), b"x")
            self.assertEqual(session.recv(1), b"")
        with tcp(port) as session:
            session.sendall(b"before")
            self.assertEqual(session.recv(6), b"before")
            write_config(self.config, self.admin, initial.replace("550ms", "900ms"))
            proc.send_signal(signal.SIGHUP)
            eventual(lambda: '"config_version":2' in (self.tmp / "cauce.log").read_text())
            session.sendall(b"still")
            self.assertEqual(session.recv(5), b"still")
            write_config(self.config, self.admin, initial)
            proc.send_signal(signal.SIGHUP)
            eventual(lambda: '"config_version":3' in (self.tmp / "cauce.log").read_text())
            proc.terminate()
            time.sleep(0.05)
            with self.assertRaises(OSError):
                tcp(port).close()
            session.sendall(b"after")
            self.assertEqual(session.recv(5), b"after")
        self.assertEqual(proc.wait(timeout=2), 0)

    def test_proxy_versions_tlvs_and_trust_boundary(self):
        server = start_server(self.stack, ThreadTcp, HalfClose)
        server.marker = b""
        v1, v2, untrusted = (free_port() for _ in range(3))
        base = 'proxy_in = { trusted_peers = ["127.0.0.1/32"], max_header_bytes = 64, header_timeout = "120ms" }\n'
        config = group("echo", endpoint(server.server_address[1]))
        config += tcp_config(v1, "echo", base + 'proxy_out = "v1"')
        config += tcp_config(v2, "echo", base + 'proxy_out = "v2"')
        config += tcp_config(untrusted, "echo", base.replace("127.0.0.1/32", "192.0.2.0/24"))
        self.serve(config)
        line = b"PROXY TCP4 192.0.2.1 198.51.100.1 5324 443\r\n"
        self.assertEqual(send_half_close(v1, line + b"app"), line + b"app")
        pair = ipaddress.IPv6Address("2001:db8::1").packed + ipaddress.IPv6Address("2001:db8::2").packed
        raw = pair + struct.pack("!HH", 5324, 443)
        v2_base = PREFIX + b"\x21\x21"
        tlv = b"\x01\x00\x02h2"
        wire = v2_base + struct.pack("!H", len(raw) + len(tlv)) + raw + tlv
        canonical = v2_base + struct.pack("!H", len(raw)) + raw
        self.assertEqual(send_half_close(v2, wire + b"app"), canonical + b"app")
        local = PREFIX + b"\x20\xff\x00\x03abc"
        self.assertTrue(send_half_close(v1, local + b"app").startswith(b"PROXY TCP4 127.0.0.1 "))
        for port, invalid in [(untrusted, line), (v1, b"PROXY TCP4 192.0.2.1"),
                              (v1, b"PROXY " + b"A" * 108), (v2, v2_base + b"\xff\xff"),
                              (v2, wire[:-5] + b"\x20\x00\x09xy")]:
            try:
                result = send_half_close(port, invalid)
            except (ConnectionResetError, BrokenPipeError):
                result = b""
            self.assertEqual(result, b"")
        with tcp(v1) as idle:
            idle.sendall(b"P")
            self.assertEqual(idle.recv(1), b"")

    def tls_origins(self):
        key, cert = self.tmp / "tls.key", self.tmp / "tls.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=route.test", "-days", "1", "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert, key)
        server_context.set_alpn_protocols(["test"])
        origins = [start_server(self.stack, ThreadTcp, UnambiguousTls) for _ in range(2)]
        for origin, marker in zip(origins, (b"route", b"default")):
            origin.context = server_context
            origin.marker = marker
        client_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_context.check_hostname = False
        client_context.load_verify_locations(cert)
        return origins, client_context

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_stream_preread_plain_and_tls_routing(self):
        (_, secure), context = self.tls_origins()
        plain = start_server(self.stack, ThreadTcp, HalfClose)
        plain.marker = b"plain:"
        local, reference_port = free_port(), free_port()
        config = group("default", endpoint(secure.server_address[1]))
        config += group("plain", endpoint(plain.server_address[1]))
        config += tls_config(local, "[]") + 'non_tls_upstream = "plain"\n'
        self.serve(config)
        reference = self.tmp / "preread.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "preread.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    map $ssl_preread_protocol $target {{
        "" 127.0.0.1:{plain.server_address[1]};
        default 127.0.0.1:{secure.server_address[1]};
    }}
    server {{
        listen 127.0.0.1:{reference_port};
        ssl_preread on;
        proxy_pass $target;
        proxy_half_close on;
    }}
}}
""")
        log = self.tmp / "preread.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference), "-e", "stderr"], log)
        try:
            eventual(lambda: "nginx/1.30.8" in log.read_text())
        except AssertionError:
            self.fail(log.read_text())
        for port in (local, reference_port):
            self.assertEqual(send_half_close(port, b"request"), b"plain:request")
            self.assertEqual(tls_client(port, None, context), b"default")
        self.assertEqual(send_half_close(local, b"\x16\x00\x00\x00\x01\x00"), b"")

    def test_tls_preread_fragmented_records_alpn_and_default(self):
        (route, default), ctx = self.tls_origins()
        port = free_port()
        config = group("route", endpoint(route.server_address[1])) + group("default", endpoint(default.server_address[1]))
        config += tls_config(port, '[{ sni = "Route.Test", alpn = "test", upstream = "route" }]')
        config += "[stream.tls_passthrough.options]\nupload_rate = 65536\n"
        self.serve(config)
        ctx.set_alpn_protocols(["test"])
        self.assertEqual(tls_client(port, "route.test", ctx, fragment=True), b"route")
        self.assertEqual(tls_client(port, None, ctx), b"default")
        ctx.set_alpn_protocols(["different"])
        self.assertEqual(tls_client(port, "route.test", ctx), b"default")
        with tcp(port) as idle:
            idle.sendall(b"\x16")
            self.assertEqual(idle.recv(1), b"")
        with tcp(port) as malformed:
            malformed.sendall(b"not TLS at all")
            self.assertEqual(malformed.recv(1), b"")
        with tcp(port) as oversized:
            oversized.sendall(b"\x16\x03\x01\x10\x00" + b"\x01" * 2500)
            try:
                self.assertEqual(oversized.recv(1), b"")
            except ConnectionResetError:
                pass

    def test_udp_ipv6_loss_order_and_amplification(self):
        origin = start_server(self.stack, ThreadUdp, Udp, host="::1")
        port = free_port(socket.AF_INET6, socket.SOCK_DGRAM)
        self.serve(group("echo", endpoint(origin.server_address[1], "::1")) + udp_config(
            port, "echo", 'max_datagram_bytes = 64\nidle_timeout = "1s"', "::1"))
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
            client.settimeout(0.5)
            client.connect(("::1", port))
            for packet in (b"first", b"second", b"loss"):
                client.send(packet)
            self.assertEqual(client.recv(128), b"second")
            self.assertEqual(client.recv(128), b"first")
            with self.assertRaises(socket.timeout):
                client.recv(128)
        # Fresh tuples have no leftover credit from the deliberately lost request.
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
            client.settimeout(0.3)
            client.connect(("::1", port))
            for packet in (b"amplify", b"x" * 65):
                client.send(packet)
            with self.assertRaises(socket.timeout):
                client.recv(128)
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
            client.settimeout(0.3)
            client.connect(("::1", port))
            client.send(b"repeat")
            self.assertEqual(client.recv(128), b"repeat")
            with self.assertRaises(socket.timeout):
                client.recv(128)
            client.send(b"")
            self.assertEqual(client.recv(128), b"")
        self.assertGreaterEqual(self.metric("udp_datagrams_dropped_total"), 11)

    def test_udp_peer_global_caps_expiration_and_origin_failure(self):
        origin = start_server(self.stack, ThreadUdp, Udp)
        good, global_cap, recover = (free_port(kind=socket.SOCK_DGRAM) for _ in range(3))
        offline = free_port(kind=socket.SOCK_DGRAM)
        config = group("echo", endpoint(origin.server_address[1])) + group("offline", endpoint(offline))
        config += udp_config(good, "echo", 'max_sessions = 2\nmax_sessions_per_ip = 1\nidle_timeout = "750ms"')
        config += udp_config(global_cap, "echo", 'max_sessions = 2\nmax_sessions_per_ip = 2\nidle_timeout = "750ms"')
        config += udp_config(recover, "offline", 'idle_timeout = "250ms"\nfailure_cooldown = "150ms"')
        self.serve(config)
        first, same, other, overflow = (self.udp(ip="127.0.0.1") for _ in range(4))
        for client, listener in ((first, good), (first, global_cap), (other, global_cap)):
            client.sendto(b"hello", ("127.0.0.1", listener))
            self.assertEqual(client.recv(64), b"hello")
        for client, listener in ((same, good), (overflow, global_cap)):
            client.settimeout(0.2)
            client.sendto(b"x", ("127.0.0.1", listener))
        for client in (same, overflow):
            with self.assertRaises(socket.timeout):
                client.recv(64)
        self.assertEqual(self.metric("udp_sessions_rejected_total"), 2)
        eventual(lambda: self.metric("udp_sessions_active") == 0)
        same.sendto(b"recovered", ("127.0.0.1", good))
        self.assertEqual(same.recv(64), b"recovered")
        first.sendto(b"offline", ("127.0.0.1", recover))
        eventual(lambda: self.metric("udp_upstream_failures_total") >= 1)
        start_server(self.stack, ThreadUdp, Udp, port=offline)
        time.sleep(0.2)
        first.sendto(b"online", ("127.0.0.1", recover))
        self.assertEqual(first.recv(64), b"online")

    def test_udp_drains_outstanding_reply(self):
        origin = start_server(self.stack, ThreadUdp, Udp)
        port = free_port(kind=socket.SOCK_DGRAM)
        proc = self.serve(group("echo", endpoint(origin.server_address[1])) + udp_config(port, "echo"))
        client = self.udp()
        client.sendto(b"first", ("127.0.0.1", port))
        eventual(lambda: self.metric("udp_sessions_active") == 1)
        proc.terminate()
        self.assertEqual(client.recv(128), b"first")
        self.assertEqual(proc.wait(timeout=2), 0)

    def test_udp_dns_with_dig(self):
        origin = start_server(self.stack, ThreadUdp, Dns)
        port = free_port(kind=socket.SOCK_DGRAM)
        self.serve(group("dns", endpoint(origin.server_address[1])) + udp_config(port, "dns"))
        result = subprocess.check_output(["dig", "@127.0.0.1", "-p", str(port), "+short", "+noedns",
                                          "+time=1", "+tries=1", "gateway.test", "A"], text=True, timeout=4)
        self.assertEqual(result.strip(), "192.0.2.42")

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_shared_stream_behaviors(self):
        ver = subprocess.run([NGINX, "-V"], capture_output=True, text=True, check=True).stderr
        self.assertIn("nginx/1.30.8\n", ver)
        self.assertIn("--with-stream_ssl_preread_module", ver)
        print(ver.strip(), flush=True)
        a, b = [start_server(self.stack, ThreadTcp, HalfClose) for _ in range(2)]
        a.marker, b.marker = b"A:", b"B:"
        udp = start_server(self.stack, ThreadUdp, Udp)
        (tls_a, tls_b), ctx = self.tls_origins()
        a_port, b_port = a.server_address[1], b.server_address[1]
        udp_port = udp.server_address[1]
        tls_a_port, tls_b_port = tls_a.server_address[1], tls_b.server_address[1]
        cauce_tcp, nginx_tcp, cauce_proxy, nginx_proxy, cauce_tls, nginx_tls = (free_port() for _ in range(6))
        cauce_udp, nginx_udp = (free_port(kind=socket.SOCK_DGRAM) for _ in range(2))
        spec = group("balance", endpoint(a_port) + ", weight = 3", endpoint(b_port))
        spec += group("plain", endpoint(a_port)) + group("udp", endpoint(udp_port))
        spec += group("route", endpoint(tls_a_port)) + group("default", endpoint(tls_b_port))
        spec += tcp_config(cauce_tcp, "balance")
        spec += tcp_config(cauce_proxy, "plain", 'proxy_in = { trusted_peers = ["127.0.0.1/32"] }\nproxy_out = "v1"')
        spec += udp_config(cauce_udp, "udp") + tls_config(cauce_tls, '[{ sni = "route.test", upstream = "route" }]')
        self.serve(spec)
        nginx = self.tmp / "nginx.conf"
        nginx.write_text(f'''
daemon off;
master_process off;
pid {self.tmp / "nginx.pid"};
error_log stderr notice;
events {{ worker_connections 128; }}
stream {{
    upstream balance {{ server 127.0.0.1:{a_port} weight=3; server 127.0.0.1:{b_port}; }}
    map $ssl_preread_server_name $target {{
        route.test 127.0.0.1:{tls_a_port};
        default 127.0.0.1:{tls_b_port};
    }}
    server {{ listen 127.0.0.1:{nginx_tcp}; proxy_pass balance; proxy_half_close on; }}
    server {{
        listen 127.0.0.1:{nginx_proxy} proxy_protocol;
        set_real_ip_from 127.0.0.1;
        proxy_protocol on;
        proxy_half_close on;
        proxy_pass 127.0.0.1:{a_port};
    }}
    server {{
        listen 127.0.0.1:{nginx_udp} udp;
        proxy_pass 127.0.0.1:{udp_port};
        proxy_responses 1;
    }}
    server {{ listen 127.0.0.1:{nginx_tls}; ssl_preread on; proxy_pass $target; }}
}}
''')
        log = self.tmp / "nginx.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(nginx)], log)
        try:
            eventual(lambda: "start" in log.read_text() or log.stat().st_size == 0, 0.5)
            eventual(lambda: send_half_close(nginx_tcp, b"ready").endswith(b"ready"))
        except AssertionError:
            self.fail(log.read_text())
        for port in (cauce_tcp, nginx_tcp):
            values = [send_half_close(port, b"payload") for _ in range(12)]
            self.assertEqual(values.count(b"A:payload"), 9)
            self.assertEqual(values.count(b"B:payload"), 3)
        for port in (cauce_proxy, nginx_proxy):
            payload = b"PROXY TCP4 192.0.2.1 198.51.100.1 5324 443\r\n"
            # NGINX sends its local destination, so compare the forwarded source
            # and application body while preserving each implementation's metadata.
            wire = send_half_close(port, payload + b"request")
            header, _, request = wire.partition(b"\r\n")
            self.assertEqual(header.split()[2], b"192.0.2.1")
            self.assertEqual(header.split()[4], b"5324")
            self.assertEqual(request, b"request")
        for port in (cauce_udp, nginx_udp):
            client = self.udp()
            for packet in (b"one", b"two packets are separate"):
                client.sendto(packet, ("127.0.0.1", port))
                self.assertEqual(client.recv(128), packet)
        for port in (cauce_tls, nginx_tls):
            self.assertEqual(tls_client(port, "route.test", ctx), b"route")
            self.assertEqual(tls_client(port, None, ctx), b"default")

    @unittest.skipUnless(NGINX, "set NGINX to the pinned NGINX 1.30.8 binary")
    def test_nginx_tcp_idle_timeout_and_preconnect_failover(self):
        origin = start_server(self.stack, ThreadTcp, Echo)
        unavailable = free_port()
        cauce_tcp, nginx_tcp, cauce_failover, nginx_failover = (free_port() for _ in range(4))
        config = group("echo", endpoint(origin.server_address[1]))
        config += group("recover", endpoint(unavailable) + ", weight = 3",
                        endpoint(origin.server_address[1]))
        config += tcp_config(cauce_tcp, "echo", 'idle_timeout = "250ms"\nmax_sessions = 1')
        config += tcp_config(cauce_failover, "recover", 'connect_attempts = 2')
        self.serve(config)
        reference = self.tmp / "timeout.conf"
        reference.write_text(f'''daemon off;
master_process off;
pid {self.tmp / "timeout.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{
    upstream recover {{
        server 127.0.0.1:{unavailable} weight=3;
        server 127.0.0.1:{origin.server_address[1]};
    }}
    server {{
        listen 127.0.0.1:{nginx_tcp};
        proxy_pass 127.0.0.1:{origin.server_address[1]};
        proxy_timeout 250ms;
        proxy_half_close on;
    }}
    server {{
        listen 127.0.0.1:{nginx_failover};
        proxy_pass recover;
        proxy_next_upstream_tries 2;
        proxy_half_close on;
    }}
}}
''')
        log = self.tmp / "timeout.log"
        start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(reference),
                                   "-e", "stderr"], log)
        try:
            eventual(lambda: send_half_close(nginx_tcp, b"ready") == b"ready")
        except AssertionError:
            self.fail(log.read_text())
        for port in (cauce_tcp, nginx_tcp):
            self.assertEqual(send_half_close(port, b"half-close"), b"half-close")
        eventual(lambda: self.metric("tcp_sessions_active") == 0)
        for port in (cauce_tcp, nginx_tcp):
            with tcp(port) as session:
                session.settimeout(2)
                started = time.monotonic()
                self.assertEqual(session.recv(1), b"")
                self.assertGreaterEqual(time.monotonic() - started, 0.15)
        self.assertEqual(send_half_close(cauce_failover, b"retry"), b"retry")
        self.assertEqual(send_half_close(nginx_failover, b"retry"), b"retry")
        self.assertIn(f"127.0.0.1:{unavailable}", log.read_text())
        self.assertEqual(self.metric("tcp_upstream_failures_total"), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
