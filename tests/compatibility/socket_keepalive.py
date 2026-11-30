"""Observe the outbound SO_KEEPALIVE state on the actual fixture connection."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import socket
import shutil
import socketserver
import ipaddress
import struct
import subprocess
import sys
import tempfile
import threading
import time

from application.test_application import receive, record
from tls_gateway import issue, openssl
from stream.interop import eventual, start_process


def peer_keepalive(peer, origin):
    source, target = peer[1], origin[1]
    ipv6 = ":" in peer[0]
    if sys.platform == "darwin":
        rows = subprocess.check_output(["/usr/sbin/netstat", "-anv", "-p", "tcp"], text=True, timeout=2)
        for line in rows.splitlines():
            field = line.split()
            if (len(field) > 13 and field[0] == ("tcp6" if ipv6 else "tcp4") and field[5] == "ESTABLISHED"
                    and field[3] == f"{peer[0]}.{source}" and field[4] == f"{origin[0]}.{target}"):
                return bool(int(field[13], 16) & socket.SO_KEEPALIVE)
    elif sys.platform.startswith("linux"):
        # After the request is acknowledged, timer 02 is the idle keepalive
        # timer for this otherwise quiescent established fixture socket.
        time.sleep(0.075)
        def linux_address(value):
            binary = ipaddress.ip_address(value).packed
            return "".join(binary[offset:offset + 4][::-1].hex().upper() for offset in range(0, len(binary), 4))
        for line in Path("/proc/net/tcp6" if ipv6 else "/proc/net/tcp").read_text().splitlines()[1:]:
            field = line.split()
            if (field[1] == f"{linux_address(peer[0])}:{source:04X}" and field[2] == f"{linux_address(origin[0])}:{target:04X}"
                    and field[3] == "01" and field[4] == "00000000:00000000"):
                timer = field[5].split(":")[0]
                if timer in ("00", "02"):
                    return timer == "02"
    raise RuntimeError("fixture could not observe the exact established loopback socket")


def h2_request(stream, wire):
    # A minimal independent HTTP/2 peer. The request carries no DATA, and
    # the test checks transport state without inspecting HPACK request fields.
    if stream.read(24) != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
        return None
    wire.write(bytes.fromhex("000000040000000000"))
    while header := stream.read(9):
        size = int.from_bytes(header[:3], "big")
        stream.read(size)
        kind, flags, ident = struct.unpack("!BBI", header[3:])
        if kind == 4 and not flags & 1:
            wire.write(bytes.fromhex("000000040100000000"))
        if kind == 1:
            return ident
    return None


def proxy_tls_reuse(config, port, resources, folder):
    files = folder / "certificates"
    files.mkdir(parents=True)
    openssl(files, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=fixture-ca", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
            "-keyout", "ca-key.pem", "-out", "ca.pem")
    issue(files, 1, "backend", "ca", "serverAuth", "backend.test")
    seen = set()

    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            peer = self.client_address
            on = peer_keepalive(peer, self.connection.getsockname())
            reused = peer in seen
            seen.add(peer)
            data = f"{'on' if on else 'off'}|{'reused' if reused else 'fresh'}".encode()
            self.send_response_only(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    origin = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(files / "backend.pem", files / "backend-key.pem")
    origin.socket = context.wrap_socket(origin.socket, server_side=True)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    resources.callback(origin.shutdown)
    address = f"127.0.0.1:{origin.server_port}"
    root = str(files / "ca.pem")
    config["upstreams"].extend({
        "id": name, "address": address, "host": "backend.test", "connections": 1,
        "idle_connections": 1, "isolation": name, "failure_backoff_ms": 100,
        "tls": {"server_name": "backend.test", "ca_file": root},
    } for name in ("tls-shared", "tls-fresh"))
    selections = [("new_on", "tls-shared", "on", "on|fresh"),
                  ("reused_off", "tls-shared", "off", "on|reused"),
                  ("new_off", "tls-fresh", "off", "off|fresh")]
    config["routes"].extend({
        "id": name, "host": "secure.compat.test", "path_prefix": "/" + name, "upstreams": [pool],
        "http_policy": {"upstream": {"socket_keepalive": option}},
    } for name, pool, option, _ in selections)
    locations = " ".join(f"location = /{name} {{ proxy_pass https://{pool}; proxy_socket_keepalive {option}; }}"
                         for name, pool, option, _ in selections)
    reference = f"""
      upstream tls-shared {{ server {address}; keepalive 1; }}
      upstream tls-fresh {{ server {address}; keepalive 1; }}
      server {{ listen 127.0.0.1:{port}; server_name secure.compat.test;
        proxy_http_version 1.1; proxy_set_header Connection "";
        proxy_ssl_verify on; proxy_ssl_trusted_certificate {json.dumps(root)};
        proxy_ssl_name backend.test; proxy_ssl_server_name on;
        {locations}
      }}
    """
    return reference, [(name.replace("_", "-") + "-tls", "/" + name, "secure.compat.test", expected)
                       for name, _, _, expected in selections]


def h2_origin(resources, directory, tls=True):
    node = shutil.which("node")
    if not node:
        raise RuntimeError("Node.js is required for the HTTP/2 socket keepalive proof")
    directory.mkdir(parents=True)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]

    class Flags(BaseHTTPRequestHandler):
        def do_GET(self):
            peer = int(self.path[1:])
            enabled = peer_keepalive(("127.0.0.1", peer), ("127.0.0.1", port))
            self.send_response_only(200)
            self.end_headers()
            self.wfile.write(b"on" if enabled else b"off")

        def log_message(self, *_):
            pass

    server = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Flags))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    resources.callback(server.shutdown)
    root = None
    key = cert = "-"
    if tls:
        openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=h2-fixture-ca", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", "ca-key.pem", "-out", "ca.pem")
        issue(directory, 1, "backend", "ca", "serverAuth", "backend.test")
        key, cert = directory / "backend-key.pem", directory / "backend.pem"
        root = directory / "ca.pem"
    output = directory / "origin.log"
    start_process(resources, [node, Path(__file__).with_name("h2_keepalive_origin.mjs"), "origin",
                              key, cert, str(port), str(server.server_port)], output, cwd=directory)
    eventual(lambda: "READY" in output.read_text())
    return f"127.0.0.1:{port}", root


def h2_keepalive(protocol, config, port, resources, folder, tls):
    transport = "tls" if tls else "clear"
    address, root = h2_origin(resources, folder / f"h2-{transport}", tls)
    primary, unused = f"h2-{transport}-primary", f"h2-{transport}-unused"
    host = f"h2-{transport}.compat.test"
    config["upstreams"].extend({
        "id": pool, "host": "backend.test", "address": address, "protocol": "http2",
        "isolation": pool, "connections": 1, "idle_connections": 1, "failure_backoff_ms": 100,
        **({"tls": {"ca_file": str(root), "server_name": "backend.test"}} if tls else {}),
    } for pool in (primary, unused))
    scheme = {"grpc": ("grpc", "grpcs"), "proxy": ("http", "https")}[protocol][tls]
    version = "proxy_http_version 2;" if protocol == "proxy" else ""
    locations = []
    cases = []
    for suffix, pool, flag, expected, stream in (
        ("fresh-on", primary, "on", "on", "1"),
        ("reused-off", primary, "off", "on", "3"),
        ("fresh-off", unused, "off", "off", "1"),
    ):
        name = f"h2-{transport}-{suffix}"
        path = "/" + name
        config["routes"].append({
            "id": name, "host": host, "path_match": "exact", "path_prefix": path,
            "upstreams": [pool], "http_policy": {"upstream": {"socket_keepalive": flag}},
        })
        locations.append(f"location = {path} {{ {protocol}_pass {scheme}://{pool}; "
                         f"{version} {protocol}_socket_keepalive {flag}; }}")
        cases.append({"name": name, "target": path, "host": host, "status": 200, "wire_h2": protocol,
                      "compare_body": False, "headers": ["x-fixture-keepalive", "x-fixture-stream"],
                      "expected_headers": {"x-fixture-keepalive": [expected], "x-fixture-stream": [stream]},
                      **({"trailers": ["grpc-status"],
                          "expected_trailers": {"grpc-status": ["0"]}} if protocol == "grpc" else {})})
    verification = (f'{protocol}_ssl_server_name on; {protocol}_ssl_name backend.test; '
                    f'{protocol}_ssl_verify on; {protocol}_ssl_trusted_certificate "{root}";' if tls else "")
    reference = f"""
        upstream {primary} {{ server {address}; keepalive 1; }}
        upstream {unused} {{ server {address}; keepalive 1; }}
        server {{
            listen 127.0.0.1:{port};
            http2 on;
            server_name {host};
            {verification}
            {' '.join(locations)}
        }}
    """
    return reference, cases


def uwsgi_tls(config, port, resources, folder, origin_handler):
    files = folder / "uwsgi-certificates"
    files.mkdir(parents=True)
    openssl(files, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=uwsgi-fixture-ca", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "ca-key.pem", "-out", "ca.pem")
    issue(files, 1, "backend", "ca", "serverAuth", "backend.test")
    issue(files, 2, "client", "ca", "clientAuth")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(files / "backend.pem", files / "backend-key.pem")
    tls.load_verify_locations(files / "ca.pem")
    tls.verify_mode = ssl.CERT_REQUIRED

    class SecureOrigin(origin_handler):
        def setup(self):
            self.request = tls.wrap_socket(self.request, server_side=True)
            super().setup()

        def handle(self):
            super().handle()
            self.connection.unwrap().close()

    class Quiet:
        daemon_threads = True

        def handle_error(self, request, client_address):
            pass

    class Tcp(Quiet, socketserver.ThreadingTCPServer):
        pass

    class Unix(Quiet, socketserver.ThreadingUnixStreamServer):
        pass

    tcp = resources.enter_context(Tcp(("127.0.0.1", 0), SecureOrigin))
    unix_dir = Path(resources.enter_context(tempfile.TemporaryDirectory(
        prefix="su-", dir=Path(__file__).resolve().parents[2] / "work")))
    unix_path = unix_dir / "origin"
    unix = resources.enter_context(Unix(str(unix_path), SecureOrigin))
    for listener in (tcp, unix):
        threading.Thread(target=listener.serve_forever, daemon=True).start()
        resources.callback(listener.shutdown)

    host = "suwsgi.compat.test"
    tcp_address = f"127.0.0.1:{tcp.server_address[1]}"
    reference = []
    requests = []
    for name, flag, address, server_name, expected in (
        ("tls-on", "on", tcp_address, "backend.test", "on"),
        ("tls-off", "off", tcp_address, "backend.test", "off"),
        ("tls-unix", "on", f"unix:{unix_path}", "backend.test", "unix"),
        ("tls-wrong-name", "on", tcp_address, "wrong.test", None),
    ):
        target = "/" + name
        config["upstreams"].append({
            "id": name, "address": address, "host": "backend.test", "protocol": "uwsgi",
            "connections": 1, "idle_connections": 0, "isolation": name, "failure_backoff_ms": 100,
            "tls": {"server_name": server_name, "ca_file": str(files / "ca.pem"), "send_sni": True,
                    "client_certificate": {"cert_file": str(files / "client.pem"),
                                           "key_file": str(files / "client-key.pem")}},
        })
        config["routes"].append({
            "id": name, "host": host, "path_match": "exact", "path_prefix": target,
            "upstreams": [name], "application": {},
            "http_policy": {"upstream": {"socket_keepalive": flag}},
        })
        reference.append(f"""
            location = {target} {{
                uwsgi_pass suwsgi://{address};
                uwsgi_socket_keepalive {flag};
                uwsgi_ssl_name {server_name};
            }}
        """)
        requests.append({"name": name, "target": target, "host": host,
                         **({"status": 502, "compare_body": False} if expected is None
                            else {"status": 200, "expected_body": expected})})
    reference = f"""
        server {{
            listen 127.0.0.1:{port};
            server_name {host};
            uwsgi_ssl_verify on;
            uwsgi_ssl_server_name on;
            uwsgi_ssl_trusted_certificate "{files / 'ca.pem'}";
            uwsgi_ssl_certificate "{files / 'client.pem'}";
            uwsgi_ssl_certificate_key "{files / 'client-key.pem'}";
            {' '.join(reference)}
        }}
    """
    return reference, requests


def fixture(protocol, config, port, resources, folder):
    class Origin(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(2)
            while self.exchange():
                pass

        def exchange(self):
            stream_id = None
            keep = False
            if protocol == "proxy":
                first = self.rfile.readline()
                if not first:
                    return
                while self.rfile.readline() not in (b"\r\n", b""):
                    pass
            elif protocol == "scgi":
                length = bytearray()
                while (byte := self.rfile.read(1)).isdigit():
                    length.extend(byte)
                if byte != b":":
                    return
                self.rfile.read(int(length) + 1)
            elif protocol == "uwsgi":
                head = self.rfile.read(4)
                if len(head) != 4:
                    return
                self.rfile.read(struct.unpack("<BHB", head)[1])
            elif protocol == "grpc":
                stream_id = h2_request(self.rfile, self.wfile)
                if stream_id is None:
                    return
            else:
                while item := receive(self.rfile):
                    if item[0] == 1:
                        keep = bool(item[1][2] & 1)
                    if item == (5, b""):
                        break
                else:
                    return

            value = (b"unix" if self.connection.family == socket.AF_UNIX else
                     b"on" if peer_keepalive(self.client_address, self.connection.getsockname()) else b"off")
            if stream_id is not None:
                # A headers-only response observes the socket option without
                # requiring the front-side HTTP/1 probe to understand gRPC.
                name = b"x-fixture-keepalive"
                headers = b"\x88\x0f\x0d\x010" + bytes([0, len(name)]) + name + bytes([len(value)]) + value
                self.wfile.write(len(headers).to_bytes(3, "big") + b"\x01\x05" + struct.pack("!I", stream_id) + headers)
                return
            prefix = (b"HTTP/1.1 200 OK\r\nConnection: close" if protocol == "proxy" else b"Status: 200 OK")
            response = prefix + b"\r\nContent-Length: " + str(len(value)).encode() + b"\r\n\r\n" + value
            if protocol == "fastcgi":
                response = record(6, response) + record(6) + record(3, bytes(8))
            self.wfile.write(response)
            return keep

    class IPv6Server(socketserver.ThreadingTCPServer):
        address_family = socket.AF_INET6

    address = config["listen"].split(":")[0]
    server = resources.enter_context(socketserver.ThreadingTCPServer((address, 0), Origin))
    ipv6 = resources.enter_context(IPv6Server(("::1", 0), Origin))
    path = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="ka-", dir=Path(__file__).resolve().parents[2] / "work"))) / "origin"
    unix = resources.enter_context(socketserver.ThreadingUnixStreamServer(str(path), Origin))
    for listener in (server, ipv6, unix):
        threading.Thread(target=listener.serve_forever, daemon=True).start()
        resources.callback(listener.shutdown)

    tcp_address = f"{address}:{server.server_address[1]}"
    transport = {"proxy": "http1", "grpc": "http2"}.get(protocol, protocol)
    endpoint = {"host": "origin.test", "isolation": "keepalive-probe", "protocol": transport,
                "connections": 4, "idle_connections": 0, "failure_backoff_ms": 100}
    tcp6_address = f"[::1]:{ipv6.server_address[1]}"
    config["upstreams"] = [dict(endpoint, id="tcp", address=tcp_address),
                           dict(endpoint, id="tcp6", address=tcp6_address),
                           dict(endpoint, id="unix", address=f"unix:{path}")]
    if protocol == "fastcgi":
        config["upstreams"].append(dict(endpoint, id="reusable", address=tcp_address, idle_connections=1))
    host = "compat.test"
    inherited_host = "inherited.test"
    config["http_policy"] = {"upstream": {"socket_keepalive": "off"}}
    config["server_policies"] = {inherited_host: {"upstream": {"socket_keepalive": "on"}}}
    application = {"document_root": "/fixture", "script": "index.php", "script_name": "/index.php"}

    def route(id_, path, flag=None, hostname=host, upstream="tcp", parent=None):
        value = {"id": id_, "host": hostname, "path_match": "exact", "path_prefix": path,
                 "upstreams": [upstream]}
        if transport not in ("http1", "http2"):
            value["application"] = ({**application, "keep_connection": upstream == "reusable"}
                                    if protocol == "fastcgi" else {})
        if flag is not None:
            value["http_policy"] = {"upstream": {"socket_keepalive": flag}}
        if parent:
            value["parent"] = parent
        return value

    parent = route("parent", "/parent", "on")
    parent["path_match"] = "literal_prefix"
    config["routes"] = [route("stock", "/"), route("on", "/on", "ON"), parent,
                        route("nested", "/parent/child", parent="parent"),
                        route("unix", "/unix", "on", upstream="unix"),
                        route("tcp6", "/tcp6", "on", upstream="tcp6"),
                        route("inherited", "/inherit", hostname=inherited_host),
                        route("override", "/override", "OFF", hostname=inherited_host)]
    if protocol == "fastcgi":
        config["routes"] += [route("fresh", "/fresh", "on", upstream="reusable"),
                             route("reused", "/reused", "off", upstream="reusable")]
    directive = f"{protocol}_socket_keepalive"
    tcp_scheme = {"proxy": "http://", "grpc": "grpc://"}.get(protocol, "")
    unix_address = f"unix:{path}" + (":" if protocol == "proxy" else "")
    unix_scheme = tcp_scheme if protocol == "proxy" else ""
    def upstream(target):
        return f"{protocol}_pass {target};"
    tcp_pass = upstream(tcp_scheme + tcp_address)
    unix_pass = upstream(unix_scheme + unix_address)
    tcp6_pass = upstream(tcp_scheme + tcp6_address)
    reuse = (f"location = /fresh {{ fastcgi_pass reusable; fastcgi_keep_conn on; {directive} on; }}"
             f"location = /reused {{ fastcgi_pass reusable; fastcgi_keep_conn on; {directive} off; }}"
             if protocol == "fastcgi" else "")
    server_start = f"server {{ listen 127.0.0.1:{port}; server_name {host};"
    reference = server_start + (
        f"location = / {{ {tcp_pass} }} location = /on {{ {tcp_pass} {directive} ON; }}"
        f"location /parent {{ {tcp_pass} {directive} on; location = /parent/child {{ {tcp_pass} }} }}"
        f"location = /unix {{ {unix_pass} {directive} on; }}"
        f"location = /tcp6 {{ {tcp6_pass} {directive} on; }} {reuse} }} "
        f"server {{ listen 127.0.0.1:{port}; server_name {inherited_host}; {directive} on;"
        f"location = /inherit {{ {tcp_pass} }} location = /override {{ {tcp_pass} {directive} OFF; }} }}"
    )
    if protocol == "fastcgi":
        reference = f"upstream reusable {{ server {tcp_address}; keepalive 1; }} " + reference
    tls_cases = []
    if protocol == "proxy":
        tls_reference, tls_cases = proxy_tls_reuse(config, port, resources, folder)
        reference += tls_reference
    extra_requests = []
    if protocol in ("proxy", "grpc"):
        reference = "http2 on; " + reference
        for tls in (False, True):
            h2_reference, requests = h2_keepalive(protocol, config, port, resources, folder, tls)
            reference += h2_reference
            extra_requests.extend(requests)
    if protocol == "uwsgi":
        tls_reference, extra_requests = uwsgi_tls(config, port, resources, folder, Origin)
        reference += tls_reference
    updated = {**config, "http_policy": {"upstream": {"socket_keepalive": "on"}}}
    reload = (f"{directive} on; " + reference, updated)
    cases = [
        ("nginx-default", "/", host, "off"),
        ("explicit-on", "/on", host, "on"),
        ("inherit-nested", "/parent/child", host, "on"),
        ("unix-connection", "/unix", host, "unix"),
        ("ipv6-connection", "/tcp6", host, "on"),
        ("inherit-server", "/inherit", inherited_host, "on"),
        ("location-off-override", "/override", inherited_host, "off"),
        ("inherit-http-after-reload", "/", host, "on"),
    ]
    if protocol == "fastcgi":
        cases[-1:-1] = [("fresh-connection", "/fresh", host, "on"),
                        ("reused-connection", "/reused", host, "on")]
    cases[-1:-1] = tls_cases
    rejects = []
    for name, flag, nginx_error in (("invalid-flag", "yes", "invalid value"),
                                    ("invalid-arity", "on off", "invalid number of arguments")):
        rejects.append({"name": name, "routes": [route("invalid", "/", flag)],
                        "reference": server_start + f"location / {{ {tcp_pass} {directive} {flag}; }} }}",
                        "error": {"cauce": "invalid YAML", "nginx": nginx_error}})
    rejects.append({"name": "invalid-context", "routes": config["routes"],
                    "proxy_edits": {"upstreams": [dict(config["upstreams"][0], socket_keepalive="on")]},
                    "reference": reference + f"upstream bad {{ server {tcp_address}; {directive} on; }}",
                    "error": {"cauce": "invalid YAML", "nginx": "directive is not allowed here"}})
    rejects.append({"name": "duplicate-flag", "routes": config["routes"],
                    "proxy_edits": {"http_policy": {"upstream": {"socket_keepalive": ["on", "off"]}}},
                    "reference": f"{directive} on; {directive} off; " + reference,
                    "error": {"cauce": "invalid YAML", "nginx": "directive is duplicate"}})
    visits = [{"name": name, "target": path, "host": hostname, "status": 200,
               **({"expected_body": "", "headers": ["x-fixture-keepalive"],
                   "expected_headers": {"x-fixture-keepalive": [value]}}
                  if protocol == "grpc" else {"expected_body": value}),
               **({"after_reload": True} if name.endswith("after-reload") else {})}
              for name, path, hostname, value in cases]
    return reference, visits[:-1] + extra_requests + visits[-1:], rejects, reload
