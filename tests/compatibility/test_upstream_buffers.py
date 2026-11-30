"""Real-socket upstream buffering across independent wire adapters."""

from contextlib import ExitStack, closing
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from unittest.mock import patch

from test_runtime_semantics import BIN, ROOT, RUNNER
sys.path.insert(0, str(ROOT / "tests/application"))
from test_application import decode_params, receive, record

PAYLOAD = bytes(range(256)) * 251


def work_directory():
    directory = ROOT / "work/compatibility-tests"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request.makefile("rb")
        self.request.settimeout(3)
        try:
            protocol = self.server.protocol
            if protocol == "http1":
                request = stream.readline()
                if not request:
                    return
                values = {}
                while (line := stream.readline()) not in (b"\r\n", b""):
                    name, value = line.decode().split(":", 1)
                    values[name.lower()] = value.strip()
                supplied = values.get("content-length", "0")
                payload = self.read_body(stream, int(supplied))
            elif protocol == "scgi":
                length = bytearray()
                while (char := stream.read(1)).isdigit():
                    length.extend(char)
                assert char == b":"
                parts = stream.read(int(length)).decode().strip("\x00").split("\x00")
                assert stream.read(1) == b","
                fields = dict(zip(parts[::2], parts[1::2]))
                supplied = fields["CONTENT_LENGTH"]
                payload = self.read_body(stream, int(supplied))
            elif protocol == "uwsgi":
                _, size, _ = struct.unpack("<BHB", stream.read(4))
                packed = stream.read(size)
                fields = {}
                position = 0
                while position < size:
                    items = []
                    for _ in range(2):
                        length, = struct.unpack_from("<H", packed, position)
                        position += 2
                        items.append(packed[position:position + length].decode())
                        position += length
                    fields[items[0]] = items[1]
                supplied = fields["CONTENT_LENGTH"]
                payload = self.read_body(stream, int(supplied))
            else:
                assert receive(stream)[0] == 1
                params = bytearray()
                while (pair := receive(stream))[0] == 4 and pair[1]:
                    params.extend(pair[1])
                supplied = decode_params(params)["CONTENT_LENGTH"]
                chunks = []
                while (pair := receive(stream))[1]:
                    assert pair[0] == 5
                    self.server.first_body.set()
                    chunks.append(pair[1])
                payload = b"".join(chunks)
            self.server.payloads.append(payload)
            output = hashlib.sha256(payload).hexdigest().encode() + b":" + supplied.encode()
            prefix = b"HTTP/1.1 200 OK\r\nConnection: close" if protocol == "http1" else b"Status: 200 OK"
            if response := getattr(self.server, "send_response", None):
                response(self, prefix)
                return
            reply = prefix + b"\r\nContent-Length: " + str(len(output)).encode() + b"\r\n\r\n" + output
            if protocol == "fastcgi":
                reply = record(6, reply) + record(6) + record(3, bytes(8))
            self.request.sendall(reply)
        finally:
            stream.close()

    def read_body(self, stream, size):
        if not size:
            return b""
        first = stream.read(1)
        if first:
            self.server.first_body.set()
        return first + stream.read(size - len(first))


def launch(stack, root, proxy):
    data_port, admin = RUNNER.available_ports(2)
    config = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
    config.update(listen=f"127.0.0.1:{data_port}", admin=f"127.0.0.1:{admin}", **proxy)
    config["logs"]["enabled"] = False
    path = root / "cauce.yaml"
    path.write_text(json.dumps({"version": 1, "proxy": config}))
    stack.enter_context(RUNNER.launch(BIN, [path], data_port, root))
    return data_port


def send(port, path, payload, chunked=False):
    data = (payload[i:i+8192] for i in range(0, len(payload), 8192)) if chunked else payload
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as connection:
        connection.request("POST", path, data, {"Host": "compat.test", "Content-Type": "multipart/form-data; boundary=test"},
                           encode_chunked=chunked)
        response = connection.getresponse()
        return response.status, response.read()


def fixtures(stack, names, route_policy):
    backends, upstreams, routes = [], [], []
    for protocol in names:
        backend = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin))
        backend.protocol = protocol
        backend.payloads = []
        backend.first_body = threading.Event()
        thread = threading.Thread(target=backend.serve_forever, daemon=True)
        thread.start()
        stack.callback(backend.shutdown)
        backends.append(backend)
        upstreams.append({"id": protocol, "address": f"127.0.0.1:{backend.server_address[1]}", "host": "upstream.test",
                          "isolation": protocol, "connections": 4, "idle_connections": 0,
                          "failure_backoff_ms": 100, "protocol": protocol})
        route = {"id": protocol, "path_prefix": f"/{protocol}", "host": "compat.test", "upstreams": [protocol],
                 "http_policy": {"upstream": route_policy}}
        if protocol != "http1":
            route["application"] = ({"document_root": "/fixture", "script": "index.php", "script_name": "/index.php"}
                                    if protocol == "fastcgi" else {})
        routes.append(route)
    return backends, {"upstreams": upstreams, "routes": routes}


class BufferTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("CAUCE_NGINX_REFERENCE"), "requires the pinned NGINX reference")
    def test_differential_request_buffering_before_upstream_transmission(self):
        reference_bin = Path(os.environ["CAUCE_NGINX_REFERENCE"]).resolve()
        RUNNER.build_version(reference_bin)
        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work_directory())))
            names = ("http1", "fastcgi", "uwsgi", "scgi")
            backends, proxy = fixtures(stack, names, {})
            reference_port, = RUNNER.available_ports(1)
            reference_locations = []
            locations = []
            for backend, base in zip(backends, proxy["routes"]):
                protocol = base["id"]
                address = f"127.0.0.1:{backend.server_address[1]}"
                directive = "proxy" if protocol == "http1" else protocol
                if protocol == "http1":
                    upstream = f"proxy_pass http://{address}; proxy_http_version 1.1;"
                else:
                    upstream = f"{protocol}_pass {address};"
                    if protocol in ("fastcgi", "uwsgi"):
                        upstream += f" {protocol}_param CONTENT_LENGTH $content_length;"
                for mode in ("on", "off"):
                    path = f"/{protocol}/{mode}"
                    value = ({"mode": "buffered", "max_bytes": "128KiB", "memory_threshold": "128KiB"}
                             if mode == "on" else {"mode": "streaming"})
                    locations.append({**base, "id": f"{protocol}-{mode}", "path_prefix": path, "path_match": "exact",
                                      "http_policy": {"upstream": {"request_buffer": value}}})
                    reference_locations.append(f"location = {path} {{ {upstream} {directive}_request_buffering {mode}; }}")
            proxy["routes"] = locations
            cauce_port = launch(stack, folder, proxy)
            nginx_folder = folder / "nginx"
            nginx_folder.mkdir()
            (nginx_folder / "logs").mkdir()
            (nginx_folder / "nginx.conf").write_text(
                "master_process off; daemon off; error_log stderr; pid nginx.pid; events {} "
                "http { access_log off; client_body_temp_path request; proxy_temp_path proxy; fastcgi_temp_path fastcgi; "
                f"uwsgi_temp_path uwsgi; scgi_temp_path scgi; server {{ listen 127.0.0.1:{reference_port}; "
                + " ".join(reference_locations) + " } }")
            stack.enter_context(RUNNER.launch(reference_bin, ["-e", "stderr", "-p", str(nginx_folder) + "/", "-c", "nginx.conf"],
                                              reference_port, nginx_folder))
            expected = hashlib.sha256(PAYLOAD).hexdigest().encode() + b":" + str(len(PAYLOAD)).encode()
            for engine, port in (("cauce", cauce_port), ("nginx", reference_port)):
                for protocol, backend in zip(names, backends):
                    for mode in ("on", "off"):
                        with self.subTest(engine=engine, protocol=protocol, buffering=mode):
                            backend.first_body.clear()
                            with closing(socket.create_connection(("127.0.0.1", port), timeout=4)) as connection:
                                prefix = f"POST /{protocol}/{mode} HTTP/1.1\r\nHost: compat.test\r\nContent-Length: {len(PAYLOAD)}\r\nConnection: close\r\n\r\n".encode()
                                connection.sendall(prefix + PAYLOAD[:8192])
                                early = backend.first_body.wait(0.5 if mode == "on" else 2)
                                connection.sendall(PAYLOAD[8192:])
                                with closing(http.client.HTTPResponse(connection)) as response:
                                    response.begin()
                                    self.assertEqual((response.status, response.read()), (200, expected))
                                self.assertEqual(early, mode == "off")
                                self.assertTrue(backend.first_body.is_set())

    def test_progressive_response_publishes_prefix_and_retains_order(self):
        names = ("http1", "fastcgi", "uwsgi", "scgi")
        prefix = PAYLOAD[:16 * 1024]
        tail = PAYLOAD * 24
        expected = prefix + tail
        release = threading.Event()

        def send_response(origin, header):
            wire = header + f"\r\nContent-Length: {len(expected)}\r\n\r\n".encode()
            fastcgi = origin.server.protocol == "fastcgi"
            def write(data):
                origin.request.sendall(record(6, data) if fastcgi else data)
            try:
                write(wire + prefix)
                if not release.wait(4):
                    return
                for offset in range(0, len(tail), 16 * 1024):
                    write(tail[offset:offset + 16 * 1024])
                if fastcgi:
                    origin.request.sendall(record(6) + record(3, bytes(8)))
            except (BrokenPipeError, ConnectionResetError):
                pass

        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work_directory())))
            spool = folder / "spool"
            spool.mkdir()
            policy = {"response_buffer": {"mode": "progressive", "memory_bytes": "16KiB",
                                          "segment_bytes": "4KiB", "disk_bytes": "128KiB"}}
            backends, proxy = fixtures(stack, names, policy)
            proxy["upstream_storage"] = {"directory": str(spool), "memory_bytes": "128KiB", "disk_bytes": "1MiB"}
            for backend in backends:
                backend.send_response = send_response
            engines = {"cauce": launch(stack, folder, proxy)}
            if reference := os.environ.get("CAUCE_NGINX_REFERENCE"):
                reference_bin = Path(reference).resolve()
                RUNNER.build_version(reference_bin)
                port, = RUNNER.available_ports(1)
                nginx = folder / "nginx"
                (nginx / "logs").mkdir(parents=True)
                locations = []
                for protocol, backend in zip(names, backends):
                    address = f"127.0.0.1:{backend.server_address[1]}"
                    target = (f"proxy_pass http://{address};" if protocol == "http1" else
                              f"{protocol}_pass {address};")
                    if protocol in ("fastcgi", "uwsgi"):
                        target += f" {protocol}_param CONTENT_LENGTH $content_length;"
                    directive = "proxy" if protocol == "http1" else protocol
                    locations.append(f"location /{protocol} {{ {target} {directive}_buffering on; }}")
                (nginx / "nginx.conf").write_text(
                    "master_process off; daemon off; error_log stderr; pid nginx.pid; events {} "
                    "http { access_log off; client_body_temp_path request; proxy_temp_path proxy; "
                    "fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi; "
                    f"server {{ listen 127.0.0.1:{port}; " + " ".join(locations) + " } }")
                stack.enter_context(RUNNER.launch(reference_bin, ["-e", "stderr", "-p", str(nginx) + "/", "-c", "nginx.conf"],
                                                  port, nginx))
                engines["nginx"] = port

            for engine, port in engines.items():
                for protocol in names:
                    with self.subTest(engine=engine, protocol=protocol):
                        release.clear()
                        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as conn:
                            conn.request("POST", f"/{protocol}", b"fixture", {"Host": "compat.test"})
                            try:
                                response = conn.getresponse()
                                self.assertEqual(response.status, 200)
                                self.assertEqual(response.read(4096), prefix[:4096])
                            finally:
                                release.set()
                            self.assertEqual(response.read(), prefix[4096:] + tail)
            self.assertEqual(list(spool.iterdir()), [])

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux descriptor inspection")
    def test_progressive_spill_releases_anonymous_file_on_cancel(self):
        large_size = 16 * 1024 * 1024
        segment = bytes(16 * 1024)

        def send_response(origin, header):
            sock = origin.request
            length = large_size if origin.server.payloads[-1] == b"large" else len(segment)
            sock.sendall(header + f"\r\nContent-Length: {length}\r\n\r\n".encode())
            try:
                for _ in range(length // len(segment)):
                    sock.sendall(segment)
            except (BrokenPipeError, ConnectionResetError):
                pass

        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work_directory())))
            spool = Path(stack.enter_context(tempfile.TemporaryDirectory(
                dir=os.environ.get("CAUCE_SPOOL_FIXTURE_DIRECTORY") or folder)))
            policy = {"response_buffer": {"mode": "progressive", "memory_bytes": "16KiB",
                                          "segment_bytes": "1KiB", "disk_bytes": "128KiB",
                                          "disk_write_bytes": "8KiB"}}
            backends, proxy = fixtures(stack, ("http1",), policy)
            backends[0].send_response = send_response
            proxy["upstream_storage"] = {"directory": str(spool), "memory_bytes": "16KiB", "disk_bytes": "128KiB"}
            port, admin = RUNNER.available_ports(2)
            config = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
            config.update(listen=f"127.0.0.1:{port}", admin=f"127.0.0.1:{admin}", **proxy)
            config["logs"]["enabled"] = False
            path = folder / "cauce.yaml"
            path.write_text(json.dumps({"version": 1, "proxy": config}))
            def spills(process):
                sizes = []
                descriptors = Path(f"/proc/{process.pid}/fd")
                for entry in descriptors.iterdir():
                    try:
                        target = Path(os.readlink(entry))
                        if target.parent == spool and target.name.endswith(" (deleted)"):
                            sizes.append(entry.stat().st_size)
                    except FileNotFoundError:
                        continue
                return sizes

            def eventually(predicate, message):
                deadline = time.monotonic() + 5
                while not predicate():
                    self.assertLess(time.monotonic(), deadline, message)
                    time.sleep(0.02)

            for restart in range(3):
                run = folder / f"restart-{restart}"
                run.mkdir()
                with patch.dict(os.environ, {"CAUCE_TRANSPORT_DIAGNOSTICS": "1"}), \
                        RUNNER.launch(BIN, [path], port, run) as (process, _):
                    fd_directory = Path(f"/proc/{process.pid}/fd")
                    initial_fds = len(list(fd_directory.iterdir()))
                    for interrupted in (False, False, True):
                        with closing(socket.socket()) as downstream:
                            downstream.settimeout(5)
                            downstream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                            downstream.connect(("127.0.0.1", port))
                            downstream.sendall(b"POST /http1 HTTP/1.1\r\nHost: compat.test\r\n"
                                               b"Content-Length: 5\r\n\r\nlarge")
                            eventually(lambda: any(spills(process)), "progressive pipe did not spill")
                            def batched_write():
                                rows = (run / "stderr.log").read_text().splitlines()
                                return any(1024 < json.loads(row)["fields"]["bytes"] <= 8192
                                           for row in rows if '"progressive_disk_write"' in row)
                            eventually(batched_write, "progressive spool did not batch segments")
                            self.assertEqual(list(spool.iterdir()), [])
                            if interrupted:
                                process.kill()
                                self.assertEqual(process.wait(5), -signal.SIGKILL)
                                self.assertFalse(fd_directory.exists())
                                self.assertEqual(list(spool.iterdir()), [])
                                break
                        eventually(lambda: not spills(process), "cancelled pipe retained a spool descriptor")
                        eventually(lambda: len(list(fd_directory.iterdir())) <= initial_fds + 2,
                                   "cancelled pipe retained network descriptors")
                        self.assertEqual(send(port, "/http1", b"small"), (200, segment))

    def test_finite_capture_retires_the_origin_while_client_is_slow(self):
        large = PAYLOAD * 128

        class KeepAlive(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                self.server.peers.append(self.client_address)
                payload = large if self.path == "/hold" else b"ready"
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_):
                pass

        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work_directory())))
            origin = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), KeepAlive))
            origin.peers = []
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            stack.callback(origin.shutdown)
            upstream = {"id": "origin", "host": "upstream.test", "isolation": "retire", "connections": 1,
                        "idle_connections": 1, "failure_backoff_ms": 100,
                        "address": f"127.0.0.1:{origin.server_port}"}
            policy = {"response_buffer": {"mode": "buffered", "max_bytes": "12MiB", "memory_threshold": "16KiB"}}
            routes = [{"id": "hold", "path_prefix": "/hold", "host": "compat.test", "upstreams": ["origin"],
                       "http_policy": {"upstream": policy}},
                      {"id": "next", "path_prefix": "/", "host": "compat.test", "upstreams": ["origin"]}]
            port = launch(stack, folder, {"upstreams": [upstream], "routes": routes,
                          "upstream_storage": {"directory": str(folder), "memory_bytes": "128KiB", "disk_bytes": "16MiB"}})
            with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as slow:
                slow.connect()
                slow.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                slow.request("GET", "/hold", headers={"Host": "compat.test"})
                pending = slow.getresponse()
                self.assertEqual(pending.status, 200)
                self.assertEqual(int(pending.getheader("Content-Length")), len(large))
                with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as fast:
                    for _ in range(8):
                        fast.request("GET", "/next", headers={"Host": "compat.test"})
                        response = fast.getresponse()
                        self.assertEqual((response.status, response.read()), (200, b"ready"))
                self.assertEqual(len(origin.peers), 9)
                self.assertEqual(len(set(origin.peers)), 1)

    def test_http1_wire_idle_counts_fragmented_headers_and_bounds_stalls(self):
        class Fragmented(socketserver.BaseRequestHandler):
            def handle(self):
                with self.request.makefile("rb") as stream:
                    line = stream.readline()
                    if not line:
                        return
                    while stream.readline() not in (b"\r\n", b""):
                        pass
                    try:
                        if b"/body-" in line:
                            self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\na")
                            pause = 1.2 if b"/body-stall " in line else 0.48 if b"/body-budget " in line else 0.24
                            for byte in b"bcde":
                                time.sleep(pause)
                                self.request.sendall(bytes([byte]))
                            return
                        for segment in (b"HTTP/1.1 200 OK\r\n", b"X-One: 1\r\n", b"X-Two: 2\r\n",
                                        b"Content-Length: 4\r\n", b"Connection: close\r\n", b"\r\ndone"):
                            self.request.sendall(segment)
                            time.sleep(1.2 if b"/stall " in line else 0.24)
                    except (BrokenPipeError, ConnectionResetError):
                        pass

        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work_directory())))
            origin = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Fragmented))
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            stack.callback(origin.shutdown)
            upstream = {"id": "origin", "host": "upstream.test", "isolation": "wire",
                        "connections": 2, "idle_connections": 1, "failure_backoff_ms": 100,
                        "address": f"127.0.0.1:{origin.server_address[1]}"}
            policy = {"http1_wire_idle": True, "read_idle_ms": "800ms", "response_headers_ms": "2200ms"}
            route = {"id": "wire", "path_prefix": "/", "host": "compat.test", "upstreams": ["origin"],
                     "http_policy": {"upstream": policy}}
            capped = {**route, "id": "absolute", "path_prefix": "/absolute", "path_match": "exact",
                      "upstreams": ["capped-origin"],
                      "http_policy": {"upstream": {**policy, "response_headers_ms": "800ms"}}}
            capped_origin = {**upstream, "id": "capped-origin", "isolation": "absolute"}
            body_cases = ("/body-progress", "/body-stall", "/body-budget")
            body_routes, body_origins = [], []
            for target in body_cases:
                name = target[1:]
                body_policy = {**policy, "response_headers_ms": "800ms"}
                if target == "/body-budget":
                    body_policy["request_ms"] = "1600ms"
                body_origins.append({**upstream, "id": name, "isolation": name})
                body_routes.append({**route, "id": name, "path_prefix": target, "path_match": "exact",
                                    "upstreams": [name], "http_policy": {"upstream": body_policy}})
            port = launch(stack, folder, {"upstreams": [upstream, capped_origin, *body_origins],
                                          "routes": [route, capped, *body_routes]})

            def body_result(port, target):
                with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
                    conn.request("GET", target, headers={"Host": "compat.test"})
                    response = conn.getresponse()
                    declared = int(response.getheader("Content-Length"))
                    try:
                        content = response.read()
                    except http.client.IncompleteRead as error:
                        content, complete = error.partial, False
                    else:
                        complete = True
                return {"status": response.status, "declared_bytes": declared, "bytes": len(content),
                        "body": content.decode(), "complete": complete}

            def check_body(port, target, expected, complete):
                result = body_result(port, target)
                self.assertEqual(result, {"status": 200, "declared_bytes": 5, "bytes": len(expected),
                                          "body": expected, "complete": complete}, target)
                return result
            observed = {}
            for target, status in (("/progress", 200), ("/stall", 504), ("/absolute", 504)):
                observation, _, _ = RUNNER.observe(port, {"target": target})
                self.assertEqual(observation["status"], status, target)
                observed[target] = status
                if status == 200:
                    self.assertEqual(observation["body_base64"], "ZG9uZQ==")
            cauce_bodies = {target: check_body(port, target, body, complete)
                            for target, body, complete in zip(body_cases, ("abcde", "a", "abcd"), (True, False, False))}
            if reference := os.environ.get("CAUCE_TEST_READ_TIMEOUT_NGINX"):
                binary = Path(reference)
                version = subprocess.run([binary, "-v"], capture_output=True, text=True, check=True)
                self.assertEqual(version.stderr.strip(), "nginx version: nginx/1.30.8")
                nginx = folder / "nginx"
                (nginx / "logs").mkdir(parents=True)
                nginx_port, = RUNNER.available_ports(1)
                config = nginx / "nginx.conf"
                config.write_text(f"""daemon off; master_process off; error_log stderr;
                    events {{}} http {{ access_log off;
                      server {{ listen 127.0.0.1:{nginx_port}; location / {{
                        proxy_read_timeout 800ms; proxy_buffering off;
                        proxy_pass http://{upstream['address']};
                      }} }}
                    }}""")
                with RUNNER.launch(binary, ["-p", f"{nginx}/", "-c", config], nginx_port, nginx):
                    reference_status = {}
                    for target, status in (("/progress", 504), ("/stall", 504)):
                        observation, _, _ = RUNNER.observe(nginx_port, {"target": target})
                        self.assertEqual(observation["status"], status)
                        reference_status[target] = status
                    nginx_bodies = {
                        target: check_body(nginx_port, target, body, complete)
                        for target, body, complete in zip(body_cases, ("abcde", "a", "abcde"), (True, False, True))
                    }
                print(json.dumps({"read_idle_ms": 800, "cauce_header_deadline_ms": 800,
                                  "cauce_request_budget_ms": 1600,
                                  "body": {"cauce": cauce_bodies, "nginx_1_30_8": nginx_bodies},
                                  "cauce": observed, "nginx_1_30_8": reference_status}))

    def test_response_phase_distinguishes_local_and_selected_upstream(self):
        class StatusOrigin(BaseHTTPRequestHandler):
            def do_GET(self):
                self.server.calls += 1
                self.send_response_only(201)
                self.send_header("Content-Length", "0")
                self.send_header("X-Observed", self.headers.get("X-Expr", "unset"))
                self.end_headers()

        with ExitStack() as stack:
            backend = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), StatusOrigin))
            backend.calls = 0
            threading.Thread(target=backend.serve_forever, daemon=True).start()
            stack.callback(backend.shutdown)
            address = f"127.0.0.1:{backend.server_port}"
            header = {"response_add": [{"name": "X-Verdict", "always": True,
                                       "value_expression": "$status|$upstream_status|$upstream_addr|$uri|$request_uri"}]}
            folder = stack.enter_context(tempfile.TemporaryDirectory(dir=work_directory()))
            origin = {"id": "origin", "address": address, "host": "upstream.test", "connections": 2,
                      "idle_connections": 0, "isolation": "local", "failure_backoff_ms": 100}
            port = launch(stack, Path(folder), {"upstreams": [origin], "variables": {"invalid": "line\r\nother"},
                                                 "routes": [
                {"id": "proxy", "host": "compat.test", "path_prefix": "/proxy", "upstreams": ["origin"],
                 "headers": {**header, "request_set_expression": {"x-expr": "$args"}}},
                {"id": "invalid", "host": "compat.test", "path_prefix": "/invalid", "upstreams": ["origin"],
                 "headers": {"request_set_expression": {"x-expr": "$invalid"}}},
                {"id": "local", "host": "compat.test", "path_prefix": "/local", "headers": header,
                 "content": {"type": "direct", "status": 404, "body": "fixture"}},
                {"id": "start", "host": "compat.test", "path_prefix": "/start",
                 "action": {"kind": "rewrite", "target": "/proxy"}},
                {"id": "redirect", "host": "compat.test", "path_prefix": "/redirect", "headers": header,
                 "action": {"kind": "redirect", "status": 302, "target": "/local"}},
            ]})
            for target, status, header in [
                ("/start?x=1", 201, f"201|201|{address}|/proxy|/start?x=1"),
                ("/proxy", 201, f"201|201|{address}|/proxy|/proxy"),
                ("/local", 404, "404|||/local|/local"),
                ("/redirect", 302, "302|||/redirect|/redirect"),
            ]:
                with self.subTest(target=target):
                    observed, _, _ = RUNNER.observe(port, {"target": target, "headers": ["x-verdict", "x-observed"],
                                                           "request_headers": {"X-Expr": "client-value"}})
                    self.assertEqual((observed["status"], observed["headers"]["x-verdict"]), (status, [header]))
                    if status == 201:
                        self.assertEqual(observed["headers"]["x-observed"], ["x=1" if "?" in target else "unset"])
            observed, _, _ = RUNNER.observe(port, {"target": "/invalid"})
            self.assertEqual(observed["status"], 400)
            self.assertEqual(backend.calls, 2)

            config = json.loads((Path(folder) / "cauce.yaml").read_text())
            config["proxy"]["routes"][0]["headers"]["request_set_expression"]["x-expr"] = "$status"
            invalid = Path(folder) / "wrong-phase.yaml"
            invalid.write_text(json.dumps(config))
            check = subprocess.run([BIN, "check", invalid], capture_output=True, text=True, timeout=5)
            self.assertEqual(check.returncode, 1)
            self.assertIn("outside its available phase", check.stderr)

    def test_cancelled_partial_capture_returns_process_quota(self):
        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work_directory())))
            policy = {"request_buffer": {"mode": "buffered", "max_bytes": len(PAYLOAD), "memory_threshold": 0}}
            backends, proxy = fixtures(stack, ("http1",), policy)
            proxy["upstream_storage"] = {"directory": str(folder), "memory_bytes": 0, "disk_bytes": len(PAYLOAD)}
            port = launch(stack, folder, proxy)
            with closing(socket.create_connection(("127.0.0.1", port), timeout=3)) as partial:
                partial.sendall(f"POST /http1 HTTP/1.1\r\nHost: compat.test\r\nContent-Length: {len(PAYLOAD)}\r\n\r\n".encode()
                                + PAYLOAD[:4096])
                time.sleep(0.1)
                self.assertEqual(send(port, "/http1", PAYLOAD)[0], 503)
                self.assertEqual(backends[0].payloads, [])
                partial.shutdown(socket.SHUT_RDWR)

            deadline = time.monotonic() + 3
            while True:
                status, _ = send(port, "/http1", PAYLOAD)
                if status == 200:
                    break
                self.assertEqual(status, 503)
                self.assertLess(time.monotonic(), deadline)
            self.assertEqual(backends[0].payloads, [PAYLOAD])
            self.assertEqual(sorted(path.name for path in folder.iterdir()), ["cauce.yaml", "stderr.log"])

    def test_buffered_connect_failover_preserves_method_and_body_guard(self):
        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work_directory())))
            policy = {"request_buffer": {"mode": "buffered", "max_bytes": "128KiB", "memory_threshold": "128KiB"}}
            backends, proxy = fixtures(stack, ("http1",), policy)
            dead, = RUNNER.available_ports(1)
            proxy["upstreams"].append({**proxy["upstreams"][0], "id": "dead", "address": f"127.0.0.1:{dead}",
                                       "weight": 64, "resilience": {"failures": 100, "max_backoff_ms": 300}})
            proxy["routes"][0].update(upstreams=["dead", "http1"], balance="weighted_round_robin",
                                      connect_retry={"rate": 100, "concurrent": 4})
            port = launch(stack, folder, proxy)
            self.assertEqual(send(port, "/http1", PAYLOAD)[0], 502)
            self.assertEqual(backends[0].payloads, [])
            with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as connection:
                connection.request("GET", "/http1", PAYLOAD, {"Host": "compat.test"})
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), hashlib.sha256(PAYLOAD).hexdigest().encode() + b":" + str(len(PAYLOAD)).encode())
            self.assertEqual(backends[0].payloads, [PAYLOAD])

    def test_response_spool_checks_body_before_client_commit(self):
        class ResponseOrigin(socketserver.BaseRequestHandler):
            def handle(self):
                stream = self.request.makefile("rb")
                head = stream.readline()
                if not head:
                    return
                while stream.readline() not in (b"\r\n", b""):
                    pass
                path = head.split()[1]
                if path == b"/partial":
                    self.request.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 800\r\n\r\npartial")
                else:
                    body = PAYLOAD if path == b"/spill" else bytes(192 * 1024)
                    self.request.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                                         + str(len(body)).encode() + b"\r\n\r\n" + body)

        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work_directory())))
            origin = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), ResponseOrigin))
            thread = threading.Thread(target=origin.serve_forever, daemon=True)
            thread.start()
            stack.callback(origin.shutdown)
            policy = {"response_buffer": {"mode": "buffered", "max_bytes": "128KiB", "memory_threshold": "4KiB"}}
            proxy = {"upstream_storage": {"directory": str(folder), "memory_bytes": "256KiB", "disk_bytes": "512KiB"},
                "upstreams": [{"id": "origin", "host": "origin.test", "isolation": "fixture", "connections": 4,
                               "idle_connections": 0, "failure_backoff_ms": 100,
                               "address": f"127.0.0.1:{origin.server_address[1]}"}],
                "routes": [{"id": "proxy", "path_prefix": "/", "host": "compat.test", "upstreams": ["origin"],
                            "http_policy": {"upstream": policy}}]}
            port = launch(stack, folder, proxy)
            for path, status, body in (("/spill", 200, PAYLOAD), ("/oversize", 502, None), ("/partial", 502, None)):
                with self.subTest(path=path), closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
                    conn.request("GET", path, headers={"Host": "compat.test"})
                    response = conn.getresponse()
                    self.assertEqual(response.status, status)
                    content = response.read()
                    if body is not None:
                        self.assertEqual(content, body)
            self.assertEqual(sorted(path.name for path in folder.iterdir()), ["cauce.yaml", "stderr.log"])

    def test_response_buffer_keeps_sse_streaming(self):
        first = b"data: first\n\n"
        second = b"data: second\n\n"
        release = threading.Event()

        class Events(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response_only(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Content-Length", str(len(first) + len(second)))
                self.end_headers()
                self.wfile.write(first)
                if release.wait(4):
                    self.wfile.write(second)

        with ExitStack() as stack:
            origin = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Events))
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            stack.callback(origin.shutdown)
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work_directory())))
            upstream = {"id": "events", "host": "origin.test", "isolation": "sse", "connections": 2,
                        "idle_connections": 0, "failure_backoff_ms": 100,
                        "address": f"127.0.0.1:{origin.server_port}"}
            policy = {"response_buffer": {"mode": "buffered", "max_bytes": "4KiB", "memory_threshold": "4KiB"}}
            route = {"id": "events", "path_prefix": "/", "host": "compat.test", "upstreams": ["events"],
                     "http_policy": {"upstream": policy}}
            port = launch(stack, folder, {"upstreams": [upstream], "routes": [route]})
            with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=2)) as client:
                try:
                    client.request("GET", "/", headers={"Host": "compat.test"})
                    response = client.getresponse()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read(len(first)), first)
                finally:
                    release.set()
                self.assertEqual(response.read(), second)

    @unittest.skipUnless(os.environ.get("CAUCE_SPOOL_FIXTURE_DIRECTORY"), "requires a dedicated bounded filesystem")
    def test_request_spool_enospc_and_reuse(self):
        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=os.environ["CAUCE_SPOOL_FIXTURE_DIRECTORY"])))
            policy = {"request_buffer": {"mode": "buffered", "max_bytes": "128KiB", "memory_threshold": 0}}
            backends, proxy = fixtures(stack, ("http1",), policy)
            proxy["upstream_storage"] = {"directory": str(folder), "memory_bytes": 0, "disk_bytes": "128KiB"}
            port = launch(stack, folder, proxy)
            import errno
            filler = folder / "filler"
            with filler.open("wb", buffering=0) as file, self.assertRaises(OSError) as exhausted:
                while True:
                    file.write(bytes(4096))
            self.assertEqual(exhausted.exception.errno, errno.ENOSPC)
            self.assertEqual(send(port, "/http1", PAYLOAD, True)[0], 503)
            self.assertEqual(backends[0].payloads, [])
            filler.unlink()
            self.assertEqual(send(port, "/http1", PAYLOAD, True)[0], 200)
            self.assertEqual(sorted(path.name for path in folder.iterdir()), ["cauce.yaml", "stderr.log"])

    def test_replay_across_adapters_and_limit(self):
        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(
                dir=os.environ.get("CAUCE_SPOOL_FIXTURE_DIRECTORY") or work_directory())))
            names = ("http1", "fastcgi", "uwsgi", "scgi")
            buffer = {"mode": "buffered", "max_bytes": "128KiB", "memory_threshold": "8KiB"}
            policy = {"request_buffer": buffer, "response_buffer": buffer}
            backends, proxy = fixtures(stack, names, policy)
            proxy["upstream_storage"] = {"directory": str(folder), "memory_bytes": "256KiB", "disk_bytes": "512KiB"}
            port = launch(stack, folder, proxy)
            for protocol, backend in zip(names, backends):
                for payload, chunked in ((b"small", False), (PAYLOAD, True), (PAYLOAD, False)):
                    with self.subTest(protocol=protocol, size=len(payload), chunked=chunked):
                        expected = f"{hashlib.sha256(payload).hexdigest()}:{len(payload)}".encode()
                        self.assertEqual(send(port, f"/{protocol}", payload, chunked), (200, expected))
                self.assertEqual(send(port, f"/{protocol}", bytes(132 * 1024))[0], 413)
                self.assertEqual(backend.payloads, [b"small", PAYLOAD, PAYLOAD])
            self.assertEqual(sorted(path.name for path in folder.iterdir()), ["cauce.yaml", "stderr.log"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
