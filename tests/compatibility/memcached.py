"""Local Memcached service and independent ASCII response fixtures."""

from copy import deepcopy
import base64
import gzip
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import threading
import time

VALUE = b"memcached value\x00\xff"
GZIP = gzip.compress(VALUE, mtime=0)


def ports(count):
    sockets = [socket.socket() for _ in range(count)]
    try:
        for listener in sockets:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in sockets]
    finally:
        for listener in sockets:
            listener.close()


def service(resources):
    binary = Path(os.environ["CAUCE_MEMCACHED_REFERENCE"]).resolve(strict=True)
    assert subprocess.check_output([binary, "-V"], text=True).strip() == "memcached 1.6.45"
    port, = ports(1)
    child = subprocess.Popen([binary, "-l", "127.0.0.1", "-p", str(port), "-U", "0", "-m", "8", "-t", "1"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop():
        child.terminate()
        child.wait(timeout=3)
    resources.callback(stop)
    deadline = time.monotonic() + 4
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), .25) as control:
                with control.makefile("rb") as reply:
                    for key, flags, data in [(b"hit", 0, VALUE), (b"gzip", 4, GZIP), (b"a%20b%25", 0, VALUE)]:
                        control.sendall(b"set %b %d 0 %d\r\n%b\r\n" % (key, flags, len(data), data))
                        assert reply.readline() == b"STORED\r\n"
            return port
        except OSError:
            if child.poll() is not None or time.monotonic() >= deadline:
                raise
            time.sleep(.02)


def frame(key, value, flags=0):
    return b"VALUE %b %d %d\r\n%b\r\nEND\r\n" % (key, flags, len(value), value)


class Origin(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        command = self.rfile.readline(257)
        if not command:
            return
        if not command.startswith(b"get ") or not command.endswith(b"\r\n") or b" " in command[4:-2]:
            self.connection.sendall(b"ERROR\r\n")
            return
        answer = self.server.reply(command[4:-2], self.client_address, self.server.server_address)
        if answer:
            try:
                self.connection.sendall(answer)
            except (BrokenPipeError, ConnectionResetError):
                pass


def origin(resources, reply, port=0):
    server = resources.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", port), Origin))
    server.daemon_threads = True
    server.reply = reply
    threading.Thread(target=server.serve_forever, daemon=True).start()
    resources.callback(server.shutdown)
    return server.server_address[1]


def delayed(seconds, answer):
    def reply(key, *_):
        time.sleep(seconds)
        return answer(key)
    return reply


def fixture(config, port, resources, _folder, *, registration="module"):
    locations = []
    upstreams = []
    cases = []
    config["routes"] = []
    service_port = service(resources) if registration in ("module", "pass", "gzip_flag") else None

    def add(name, peers, *, key="hit", reference_key=None, policies=None, upstream_policy=None,
            nginx="", target=None, method="GET", status=200, value=VALUE, headers=None, **stimuli):
        addresses = [f"127.0.0.1:{peer}" if isinstance(peer, int) else peer for peer in peers]
        ident = name.replace("-", "_")
        targets = []
        for index, address in enumerate(addresses):
            backend = f"{ident}_{index}"
            config["upstreams"].append({
                "id": backend, "host": "memcached.test", "address": address,
                "protocol": "memcached", "isolation": "memcached", "connections": 4,
                "idle_connections": 0, "failure_backoff_ms": 1,
            })
            targets.append(backend)
        upstreams.append("upstream %s { %s }" % (
            ident, " ".join(f"server {address} max_fails=0;" for address in addresses)))
        route = {"id": ident, "host": "compat.test", "path_match": "exact", "path_prefix": f"/{name}",
                 "memcached_key": key, "upstreams": targets, "http_policy": {}}
        if policies is not None:
            route["http_policy"]["memcached"] = policies
        if upstream_policy is not None:
            route["http_policy"]["upstream"] = upstream_policy
        config["routes"].append(route)
        reference_key = key if reference_key is None else reference_key
        locations.append(f'location = /{name} {{ set $memcached_key "{reference_key}"; '
                         f'memcached_pass {ident}; {nginx} }}')
        case = {"name": name, "target": target or f"/{name}", "method": method, "status": status, **stimuli}
        if status == 200:
            case["expected_body_base64"] = base64.b64encode(b"" if method == "HEAD" else value).decode()
            fields = {"content-type": ["text/plain"], "content-length": [str(len(value))], **(headers or {})}
            case.update(headers=list(fields), expected_headers=fields)
        else:
            case["compare_body"] = False
        cases.append(case)

    if registration in ("module", "pass", "gzip_flag"):
        add("real-hit", [service_port])
        add("real-head", [service_port], method="HEAD")
        add("real-miss", [service_port], key="missing", status=404)
        add("real-gzip", [service_port], key="gzip", policies={"gzip_flag": 4},
            nginx="memcached_gzip_flag 4;", value=GZIP, headers={"content-encoding": ["gzip"]})
        add("real-gzip-default-off", [service_port], key="gzip", value=GZIP, headers={"content-encoding": []})
        if registration in ("module", "pass"):
            add("real-method-rejected", [service_port], method="POST", status=405)
            add("real-escaped-key", [service_port], key="a b%", value=VALUE)

    if registration in ("bind", "module"):
        ref, cauce = ports(2)
        peer = origin(resources, lambda key, addr, _: frame(key, b"bound" if addr[1] in {ref, cauce} else b"unbound"))
        add("bind-literal", [peer], policies={"bind": f"127.0.0.1:{cauce}"},
            nginx=f"memcached_bind 127.0.0.1:{ref};", value=b"bound")
        add("bind-off", [peer], policies={"bind": "off"}, nginx="memcached_bind off;", value=b"unbound")

    if registration in ("buffer_size", "module"):
        peer = origin(resources, lambda key, *_: frame(key, VALUE))
        key = "a" * 60
        add("buffer-allows-header", [peer], key=key, policies={"buffer_size": 128},
            nginx="memcached_buffer_size 128;")
        add("buffer-rejects-long-header", [peer], key=key, policies={"buffer_size": 32},
            nginx="memcached_buffer_size 32;", status=502)

    if registration in ("connect_timeout", "send_timeout"):
        peer = origin(resources, lambda key, *_: frame(key, VALUE))
        field = registration.removesuffix("_timeout") + "_ms"
        if registration == "send_timeout":
            field = "write_idle_ms"
        add("explicit-budget-healthy", [peer], upstream_policy={field: 500},
            nginx=f"memcached_{registration} 500ms;")
        dead, = ports(1)
        add("explicit-budget-connect-refused", [dead], upstream_policy={field: 500},
            nginx=f"memcached_{registration} 500ms;", status=502)

    if registration in ("read_timeout", "next_upstream", "module"):
        peer = origin(resources, delayed(.24, lambda key: frame(key, VALUE)))
        add("read-slow-passes", [peer], upstream_policy={"read_idle_ms": 800},
            nginx="memcached_read_timeout 800ms;")
        add("read-idle-times-out", [peer], upstream_policy={"read_idle_ms": 80},
            nginx="memcached_read_timeout 80ms;", status=504)

    if registration in ("next_upstream", "next_upstream_tries", "next_upstream_timeout", "module"):
        peer = origin(resources, lambda key, *_: frame(key, VALUE))
        miss = origin(resources, lambda *_: b"END\r\n")
        invalid = origin(resources, lambda *_: b"VALUE wrong 0 3\r\nxyz\r\nEND\r\n")
        error = origin(resources, delayed(.18, lambda _: None))
        add("retry-miss-by-policy", [miss, peer], policies={"next_upstream": ["not_found"]},
            nginx="memcached_next_upstream not_found;")
        add("retry-invalid-by-policy", [invalid, peer], policies={"next_upstream": ["invalid_response"]},
            nginx="memcached_next_upstream invalid_response;")
        add("retry-off", [miss, peer], policies={"next_upstream": ["off"]},
            nginx="memcached_next_upstream off;", status=404)
        add("retry-one-attempt", [invalid, peer],
            policies={"next_upstream": ["invalid_response"], "next_upstream_tries": 1},
            nginx="memcached_next_upstream invalid_response; memcached_next_upstream_tries 1;", status=502)
        add("retry-two-attempts", [invalid, peer],
            policies={"next_upstream": ["invalid_response"], "next_upstream_tries": 2},
            nginx="memcached_next_upstream invalid_response; memcached_next_upstream_tries 2;")
        add("retry-expired-window", [error, peer], policies={"next_upstream_timeout": 60},
            nginx="memcached_next_upstream_timeout 60ms;", status=502)
        add("retry-unlimited-window", [error, peer], policies={"next_upstream_timeout": 0},
            nginx="memcached_next_upstream_timeout 0;")

    if registration in ("socket_keepalive", "module"):
        from socket_keepalive import peer_keepalive

        peer = origin(resources, lambda key, addr, own: frame(key, b"on" if peer_keepalive(addr, own) else b"off"))
        add("kernel-keepalive-stock-off", [peer], value=b"off")
        add("kernel-keepalive-explicit-on", [peer], upstream_policy={"socket_keepalive": "on"},
            nginx="memcached_socket_keepalive on;", value=b"on")

    server = f"server {{ listen 127.0.0.1:{port}; server_name compat.test; default_type text/plain;"
    reference = " ".join(upstreams) + server + " ".join(locations) + "}"
    if registration == "socket_keepalive":
        from tempfile import TemporaryDirectory
        from stream.interop import ThreadUnix, start_server

        temp = resources.enter_context(TemporaryDirectory(prefix="memcached-"))
        path = str(Path(temp) / "socket")
        unix = start_server(resources, ThreadUnix, Origin, path=path)
        unix.reply = lambda key, *_: frame(key, b"unix-value")
        add("unix-ascii", [f"unix:{path}"], value=b"unix-value",
            upstream_policy={"socket_keepalive": "on"}, nginx="memcached_socket_keepalive on;")
        base_locations = locations[:]
        locations.clear()
        host = "inherit.test"
        config["server_policies"] = {host: {"upstream": {"socket_keepalive": "on"}}}
        add("parent-policy", [peer], host=host, value=b"on")
        add("local-off", [peer], host=host, value=b"off",
            upstream_policy={"socket_keepalive": "off"}, nginx="memcached_socket_keepalive off;")
        for route in config["routes"][-2:]:
            route["host"] = host
        for case in cases[-2:]:
            updated = {**case, "name": "reload-" + case["name"], "after_reload": True,
                       "expected_body_base64": base64.b64encode(b"off").decode()}
            updated["expected_headers"] = {**case["expected_headers"], "content-length": ["3"]}
            cases.append(updated)
        parent = (server.replace("compat.test", host) + " memcached_socket_keepalive on; " +
                  " ".join(locations) + "}")
        updated_parent = parent.replace("memcached_socket_keepalive on;", "memcached_socket_keepalive off;", 1)
        reference = " ".join(upstreams) + server + " ".join(base_locations) + "}" + parent
        updated_reference = " ".join(upstreams) + server + " ".join(base_locations) + "}" + updated_parent
        updated_config = deepcopy(config)
        updated_config["server_policies"][host]["upstream"]["socket_keepalive"] = "off"
        rejections = []
        for name, directive, value, diagnostic in (
            ("invalid-socket_keepalive", "memcached_socket_keepalive invalid;", "invalid", "invalid value"),
            ("missing-socket_keepalive-argument", "memcached_socket_keepalive;", "", "invalid number of arguments"),
            ("extra-socket_keepalive-argument", "memcached_socket_keepalive on off;", ["on", "off"],
             "invalid number of arguments"),
            ("duplicate-socket_keepalive", "memcached_socket_keepalive on; memcached_socket_keepalive off;",
             "on", "is duplicate"),
        ):
            case = {"name": name, "routes": [{**config["routes"][0], "http_policy": {
                        "upstream": {"socket_keepalive": value}}}],
                    "reference": server + "location / { " + directive + " } }",
                    "error": {"cauce": "invalid YAML", "nginx": diagnostic}}
            if name == "duplicate-socket_keepalive":
                case["duplicate_cauce"] = "http_policy"
            rejections.append(case)
        return reference, cases, rejections, (updated_reference, updated_config)
    if registration == "module":
        next_config = deepcopy(config)
        next_config["http_policy"] = {"memcached": {"gzip_flag": 4}}
        cases.append({"name": "gzip-inherited-after-reload", "target": "/real-gzip-default-off",
                      "status": 200, "after_reload": True, "expected_body_base64": base64.b64encode(GZIP).decode(),
                      "headers": ["content-encoding"], "expected_headers": {"content-encoding": ["gzip"]}})
        changed = "memcached_gzip_flag 4; " + reference
        return reference, cases, [], (changed, next_config)
    nginx_bad, cauce_bad, message = {
        "pass": ("memcached_pass 127.0.0.1:99999;", {"upstreams": ["unknown-origin"]}, "unknown or empty route upstreams"),
        "bind": ("memcached_bind invalid;", {"http_policy": {"memcached": {"bind": "invalid"}}}, "invalid YAML"),
        "buffer_size": ("memcached_buffer_size invalid;", {"http_policy": {"memcached": {"buffer_size": "invalid"}}}, "invalid YAML"),
        "connect_timeout": ("memcached_connect_timeout invalid;", {"http_policy": {"upstream": {"connect_ms": "invalid"}}}, "invalid YAML"),
        "send_timeout": ("memcached_send_timeout invalid;", {"http_policy": {"upstream": {"write_idle_ms": "invalid"}}}, "invalid YAML"),
        "read_timeout": ("memcached_read_timeout invalid;", {"http_policy": {"upstream": {"read_idle_ms": "invalid"}}}, "invalid YAML"),
        "gzip_flag": ("memcached_gzip_flag invalid;", {"http_policy": {"memcached": {"gzip_flag": "invalid"}}}, "invalid YAML"),
        "next_upstream": ("memcached_next_upstream invalid;", {"http_policy": {"memcached": {"next_upstream": ["invalid"]}}}, "invalid YAML"),
        "next_upstream_tries": ("memcached_next_upstream_tries invalid;", {"http_policy": {"memcached": {"next_upstream_tries": "invalid"}}}, "invalid YAML"),
        "next_upstream_timeout": ("memcached_next_upstream_timeout invalid;", {"http_policy": {"memcached": {"next_upstream_timeout": "invalid"}}}, "invalid YAML"),
    }[registration]
    rejected = [{"name": f"invalid-{registration}", "routes": [{**config["routes"][0], **cauce_bad}],
                 "reference": server + "location / { " + nginx_bad + " } }",
                 "error": {"cauce": message, "nginx": "[emerg]"}}]
    return reference, cases, rejected
