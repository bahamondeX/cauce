"""Real-socket navigation and authorization tests against the compiled gateway."""
from contextlib import ExitStack, closing
import base64
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import socketserver
import struct
import tempfile
import threading
import time
import tomllib
import unittest
from pathlib import Path

from test_runtime_semantics import BIN, ROOT, RUNNER, local, route


def client(port, target, method="GET", headers=None, body=None):
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as connection:
        connection.request(method, target, body, {"Host": "compat.test", **(headers or {})})
        response = connection.getresponse()
        return response.status, response.read(), response.getheaders()


def gateway(stack, folder, routes, **options):
    port, admin = RUNNER.available_ports(2)
    config = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
    config.update(listen=f"127.0.0.1:{port}", admin=f"127.0.0.1:{admin}",
                  upstreams=[], routes=routes)
    config["limits"].update(options.pop("limits", {}))
    config.update(options)
    config["logs"]["enabled"] = False
    path = folder / "cauce.yaml"
    path.write_text(json.dumps({"version": 1, "proxy": config}))
    stack.enter_context(RUNNER.launch(BIN, [path], port, folder))
    return port


def page(status, target, **options):
    return {"statuses": [status], "target": target, **options}


class HttpExecution(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        work = ROOT / "work/compatibility-tests"
        work.mkdir(parents=True, exist_ok=True)
        self.folder = Path(self.stack.enter_context(tempfile.TemporaryDirectory(dir=work)))

    def test_local_error_page_method_query_status_and_recursion(self):
        final = {"body_expression": "$request_method|$uri|$args|$request_uri"}
        port = gateway(self.stack, self.folder, [
            route("uri", path_prefix="/uri", content=local(404), http_policy={
                "error_pages": [page(404, "/final?fresh=2", response_status=201)],
            }),
            route("named", path_prefix="/named", content=local(404), http_policy={
                "error_pages": [page(404, "@receiver", response_status="destination")],
            }),
            route("receiver", path_match="named", path_pattern="receiver",
                  internal=True, content=local(**final)),
            route("final", path_prefix="/final", internal=True, content=local(**final)),
            route("head", path_prefix="/head", content=local(404), http_policy={
                "error_pages": [page(404, "/final")],
            }),
            route("external", path_prefix="/external", content=local(404), http_policy={
                "error_pages": [page(404, "https://fixture.invalid/help", response_status=307)],
            }),
            route("loop", path_prefix="/loop", content=local(404), http_policy={
                "error_pages": [page(404, "/loop")], "recursive_error_pages": True,
            }),
            route("once", path_prefix="/once", content=local(404), http_policy={
                "error_pages": [page(404, "/loop")],
            }),
        ])
        self.assertEqual(client(port, "/uri?old=1", "POST", body=b"once")[:2],
                         (201, b"GET|/final|fresh=2|/uri?old=1"))
        self.assertEqual(client(port, "/named?old=1", "POST", body=b"once")[:2],
                         (200, b"POST|/named|old=1|/named?old=1"))
        self.assertEqual(client(port, "/head?old=1", "HEAD")[:2], (404, b""))
        status, _, headers = client(port, "/external")
        self.assertEqual(status, 307)
        self.assertEqual(dict(headers)["location"], "https://fixture.invalid/help")
        self.assertEqual(client(port, "/loop")[:2], (500, b"internal_redirect_limit"))
        self.assertEqual(client(port, "/once")[0], 404)
        self.assertEqual(client(port, "/final")[0], 404)

    def test_try_files_status_named_and_index_reselect_destination_policy(self):
        public = self.folder / "files"
        public.mkdir()
        (public / "ready.txt").write_bytes(b"secure candidate")
        (public / "index.html").write_bytes(b"static file must not win")
        (public / "selflink").symlink_to("/etc/passwd")
        static = {"type": "static", "alias": str(public)}
        port = gateway(self.stack, self.folder, [
            route("indexed", path_prefix="/indexed/", content={**static, "index_reselect": True}),
            route("index", path_match="exact", path_prefix="/indexed/index.html",
                  internal=True, content=local(body_expression="$uri|$args|$request_uri"),
                  http_policy={"response_add": [{"name": "X-Index", "value": "winner"}]}),
            route("try", path_prefix="/try/", content={**static, "try_files": ["$candidate", "$uri"],
                                                           "try_files_terminal": "@missing"}),
            route("status", path_prefix="/status/", content={**static, "try_files": ["$uri"],
                                                                 "try_files_terminal": 410}),
            route("denied", path_prefix="/denied/", content={**static, "index_reselect": True}),
            route("private", path_match="exact", path_prefix="/denied/index.html", internal=True,
                  content=local(body="protected"), http_policy={"access": {"rules": [{"action": "deny", "network": "all"}]}}),
            route("missing", path_match="named", path_pattern="missing", internal=True,
                  content=local(body_expression="$request_method|$uri|$args")),
        ], variables={"candidate": "/try/ready.txt"})
        self.assertEqual(client(port, "/try/otherwise-missing")[:2], (200, b"secure candidate"))
        self.assertEqual(client(port, "/status/selflink")[0], 410)
        status, body, headers = client(port, "/indexed/?q=1")
        self.assertEqual((status, body), (200, b"/indexed/index.html|q=1|/indexed/?q=1"))
        self.assertEqual(dict(headers)["x-index"], "winner")
        self.assertEqual(client(port, "/denied/")[0], 403)
        self.assertEqual(client(port, "/indexed/index.html")[0], 404)

    def test_trusted_upstream_redirects_and_interception(self):
        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                self.answer()

            def do_POST(self):
                self.rfile.read(int(self.headers.get("content-length", 0)))
                self.answer()

            def answer(self):
                path = self.path.split("?")[0]
                code, header = {
                    "/trusted": (200, "/private?from=origin"),
                    "/untrusted": (200, "/private"),
                    "/bad": (200, "https://fixture.invalid/private"),
                    "/escape": (200, "/public"),
                    "/cycle": (200, "/cycle"),
                    "/spoof": (200, self.headers.get("x-accel-redirect")),
                    "/failed": (404, None),
                }[path]
                self.send_response_only(code)
                self.send_header("Content-Length", "6")
                if header:
                    self.send_header("X-Accel-Redirect", header)
                self.end_headers()
                self.wfile.write(b"origin")

            def log_message(self, *_):
                pass

        origin = self.stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.stack.callback(origin.shutdown)
        paths = ("trusted", "untrusted", "bad", "escape", "cycle", "spoof", "failed")
        policies = {name: {"trust_upstream_redirect": name != "untrusted"} for name in paths}
        policies["failed"].update(intercept_errors=True, error_pages=[
            page(404, "/private?from=intercept", response_status="destination"),
        ])
        routes = [route(name, path_prefix=f"/{name}", upstreams=["origin"],
                        internal=True if name == "cycle" else None, http_policy=policies[name]) for name in paths]
        routes += [
            route("private", path_prefix="/private", internal=True,
                  content=local(body_expression="$request_method|$uri|$args|$request_uri")),
            route("public", path_prefix="/public", content=local(body="public")),
            route("cycle_start", path_prefix="/cycle-start",
                  action={"kind": "rewrite", "target": "/cycle"}),
        ]
        port = gateway(self.stack, self.folder, routes, upstreams=[
            {"id": "origin", "address": f"127.0.0.1:{origin.server_port}", "host": "origin.test",
             "connections": 2, "idle_connections": 1, "isolation": "execution", "failure_backoff_ms": 100},
        ])
        self.assertEqual(client(port, "/trusted?old=1", "POST", body=b"once")[:2],
                         (200, b"GET|/private|from=origin|/trusted?old=1"))
        status, body, headers = client(port, "/untrusted")
        self.assertEqual((status, body), (200, b"origin"))
        self.assertNotIn("x-accel-redirect", dict(headers))
        self.assertEqual(client(port, "/spoof", headers={"X-Accel-Redirect": "/private"})[:2], (200, b"origin"))
        self.assertEqual(client(port, "/bad")[0], 404)
        self.assertEqual(client(port, "/escape")[0], 404)
        self.assertEqual(client(port, "/private", headers={"X-Accel-Redirect": "/private"})[0], 404)
        self.assertEqual(client(port, "/cycle-start")[0], 500)
        self.assertEqual(client(port, "/failed")[:2], (200, b"GET|/private|from=intercept|/failed"))

    def test_basic_auth_and_satisfy_compose_with_method_specific_access(self):
        salt = b"diagnostic-salt!"
        digest = hashlib.pbkdf2_hmac("sha256", b"fixture-only", salt, 100_000)
        users = self.folder / "users"
        users.write_bytes(b"demo:pbkdf2-sha256$100000$" + base64.b64encode(salt)
                          + b"$" + base64.b64encode(digest) + b"\n")
        users.chmod(0o600)
        deny = {"action": "deny", "network": "all"}
        allow = {"action": "allow", "network": "127.0.0.1"}
        port = gateway(self.stack, self.folder, [
            route("all", path_prefix="/all", content=local(body="success"),
                  http_policy={"access": {"rules": [deny]}}),
            route("any", path_prefix="/any", content=local(body="success"),
                  http_policy={"authentication": {"satisfy": "any"},
                               "access": {"rules": [deny], "methods": [{"method": "GET", "rules": [allow]}]}}),
            route("challenge", path_prefix="/challenge", content=local(body="success"),
                  http_policy={"response_add": [{"name": "X-Checked", "value_expression": "$status", "always": True}]}),
            route("off", path_prefix="/off", content=local(body="success"),
                  http_policy={"authentication": {"basic": False}}),
        ], http_policy={"authentication": {"basic": {"realm": "Fixture", "users_file": str(users)}}})
        supplied = {"Authorization": "Basic " + base64.b64encode(b"demo:fixture-only").decode()}
        wrong = {"Authorization": "Basic " + base64.b64encode(b"demo:wrong").decode()}
        unknown = {"Authorization": "Basic " + base64.b64encode(b"missing:wrong").decode()}
        self.assertEqual(client(port, "/all", headers=supplied)[0], 403)
        self.assertEqual(client(port, "/any")[0], 200)
        self.assertEqual(client(port, "/any", "POST")[0], 401)
        self.assertEqual(client(port, "/any", "POST", supplied)[0], 200)
        status, _, headers = client(port, "/challenge", headers=wrong)
        self.assertEqual(status, 401)
        self.assertEqual(dict(headers)["www-authenticate"], 'Basic realm="Fixture"')
        self.assertEqual(dict(headers)["x-checked"], "401")
        self.assertEqual(client(port, "/challenge", headers=unknown)[0], 401)
        self.assertEqual(client(port, "/challenge", headers=supplied)[0], 200)
        self.assertEqual(client(port, "/off")[0], 200)

    def test_auth_subrequests_share_the_admitted_slot_and_isolate_assignments(self):
        observations = []

        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                identity = self.headers.get("Authorization")
                observations.append((self.path, self.headers.get("X-Request-ID"),
                                     identity, self.headers.get("X-Spoofed"), self.headers.get("Content-Length")))
                code = {"Bearer allowed": 204, "Bearer denied": 403, "Bearer broken": 502}.get(identity, 401)
                self.send_response_only(code)
                if code == 204:
                    self.send_header("X-Subject", "trusted-user")
                elif code == 401:
                    self.send_header("WWW-Authenticate", 'Bearer realm="Fixture"')
                self.end_headers()

            def log_message(self, *_):
                pass

        origin = self.stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.stack.callback(origin.shutdown)
        policy = {"request": {"target": "/auth?token=fixture", "forward_headers": ["Authorization"],
                              "set": {"subject": "x-subject", "auth_result": "status"}}}
        port = gateway(self.stack, self.folder, [
            route("protected", path_prefix="/protected",
                  content=local(body_expression="$request_method|$subject|$auth_result|$uri|$request_id"),
                  http_policy={"authentication": policy}),
            route("auth", path_prefix="/auth", upstreams=["origin"], internal=True),
            route("public", path_prefix="/public", content=local(body_expression="$subject|$auth_result")),
            route("recurse", path_prefix="/recurse", content=local(body="unreachable"),
                  http_policy={"authentication": {"request": {"target": "/recurse"}}}),
        ], limits={"requests": 1}, upstreams=[
            {"id": "origin", "address": f"127.0.0.1:{origin.server_port}", "host": "origin.test",
             "connections": 1, "idle_connections": 0, "isolation": "authorization", "failure_backoff_ms": 100},
        ])
        status, body, headers = client(port, "/protected", "POST",
                                       {"Authorization": "Bearer allowed", "X-Spoofed": "external"}, b"ignored")
        self.assertEqual(status, 200)
        parent_id = dict(headers)["x-request-id"]
        self.assertEqual(body, f"POST|trusted-user|204|/protected|{parent_id}".encode())
        self.assertEqual(observations[0], ("/auth?token=fixture", parent_id + ".1", "Bearer allowed", None, "0"))
        self.assertEqual(client(port, "/public")[:2], (200, b"|"))
        self.assertEqual(client(port, "/auth")[0], 404)
        status, _, headers = client(port, "/protected")
        self.assertEqual(status, 401)
        self.assertEqual(dict(headers)["www-authenticate"], 'Bearer realm="Fixture"')
        self.assertEqual(client(port, "/protected", headers={"Authorization": "Bearer denied"})[0], 403)
        self.assertEqual(client(port, "/protected", headers={"Authorization": "Bearer broken"})[0], 500)
        self.assertEqual(client(port, "/recurse")[0], 500)

    def test_mirror_replays_only_an_explicit_bounded_body_and_cannot_override_primary(self):
        seen = {}
        entered = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)

        class Origin(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                seen[self.path] = (body, self.headers.get("Authorization"))
                if self.path.startswith("/shadow"):
                    entered.set()
                    release.wait(3)
                    code, result = 502, b"discard"
                else:
                    code, result = 200, b"primary"
                self.send_response_only(code)
                self.send_header("Content-Length", str(len(result)))
                self.end_headers()
                try:
                    self.wfile.write(result)
                except OSError:
                    pass

            def log_message(self, *_):
                pass

        origin = self.stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.stack.callback(origin.shutdown)
        port = gateway(self.stack, self.folder, [
            route("main", path_prefix="/main", upstreams=["origin"],
                  http_policy={"mirror": {"targets": ["/shadow"], "request_body_max_bytes": 1024}}),
            route("shadow", path_prefix="/shadow", upstreams=["origin"], internal=True),
        ], upstreams=[
            {"id": "origin", "address": f"127.0.0.1:{origin.server_port}", "host": "origin.test",
             "connections": 2, "idle_connections": 0, "isolation": "mirror", "failure_backoff_ms": 100},
        ])
        self.assertEqual(client(port, "/main?a=1", "POST", {"Authorization": "Bearer primary-only"},
                                b"sample")[:2], (200, b"primary"))
        self.assertTrue(entered.wait(2))
        self.assertEqual(seen["/shadow?a=1"], (b"sample", None))
        self.assertEqual(seen["/main?a=1"], (b"sample", "Bearer primary-only"))
        release.set()
        self.assertEqual(client(port, "/shadow", "POST", body=b"external")[0], 404)

    def test_addition_preserves_order_and_limits_inclusions_to_selected_responses(self):
        html = {"content_type": "text/html; charset=utf-8"}
        addition = {"before": "/fragment?label=before", "after": "/fragment?label=after"}
        port = gateway(self.stack, self.folder, [
            route("page", path_prefix="/page", content=local(body="main", **html),
                  http_policy={"addition": addition}),
            route("plain", path_prefix="/plain", content=local(body="plain"),
                  http_policy={"addition": addition}),
            route("error", path_prefix="/error", content=local(404, body="missing", **html),
                  http_policy={"addition": addition}),
            route("sse", path_prefix="/events", content=local(body="data: fixture", content_type="Text/Event-Stream"),
                  http_policy={"addition": {**addition, "types": ["*"]}}),
            route("grpc", path_prefix="/rpc", content=local(body="fixture", content_type="Application/GRPC+proto"),
                  http_policy={"addition": {**addition, "types": ["*"]}}),
            route("fragment", path_prefix="/fragment", internal=True, content=local(body_expression="[$args]")),
        ])
        status, body, headers = client(port, "/page")
        self.assertEqual((status, body), (200, b"[label=before]main[label=after]"))
        self.assertNotIn("content-length", dict(headers))
        self.assertEqual(client(port, "/page", "HEAD")[:2], (200, b""))
        self.assertEqual(client(port, "/plain")[:2], (200, b"plain"))
        self.assertEqual(client(port, "/error")[:2], (404, b"missing"))
        self.assertEqual(client(port, "/events")[:2], (200, b"data: fixture"))
        self.assertEqual(client(port, "/rpc")[:2], (200, b"fixture"))
        self.assertEqual(client(port, "/fragment")[0], 404)

    def test_ssi_rejects_private_targets_outside_its_allowlist(self):
        value = ('<!--# include virtual="/allowed" -->'
                 '<!--# include virtual="/private" -->'
                 '<!--# include virtual="http://127.0.0.1/private" -->')
        port = gateway(self.stack, self.folder, [
            route("document", path_prefix="/document",
                  content=local(body=value, content_type="text/html"),
                  http_policy={"ssi":{"enabled":True,"silent_errors":True,"virtual_includes":["/allowed"]}}),
            route("allowed", path_prefix="/allowed", internal=True, content=local(body="visible")),
            route("private", path_prefix="/private", internal=True, content=local(body="private bytes")),
        ])
        status, body, headers = client(port, "/document")
        self.assertEqual((status, body), (200, b"visible"))
        self.assertEqual(dict(headers)["cache-control"], "private, no-store")
        self.assertEqual(client(port, "/private")[0], 404)

    def test_generated_gateway_error_and_denial_use_route_finalization(self):
        closed = self.stack.enter_context(socket.socket())
        closed.bind(("127.0.0.1", 0))
        status_headers = [
            {"name": "X-Status", "value_expression": "$status", "always": True},
            {"name": "X-Success-Only", "value": "not-on-error"},
        ]
        port = gateway(self.stack, self.folder, [
            route("failed", path_prefix="/failed", upstreams=["unavailable"], http_policy={
                "error_pages": [{"statuses": [502, 504], "target": "/rescue?source=connection",
                                 "response_status": 502}],
            }),
            route("rescue", path_prefix="/rescue", internal=True,
                  content=local(body_expression="$request_method|$args|$request_uri"),
                  http_policy={"response_add": status_headers}),
            route("denied", path_prefix="/denied", content=local(body="protected"),
                  http_policy={"access": {"rules": [{"action": "deny", "network": "all"}]},
                               "response_add": status_headers}),
        ], upstreams=[{"id": "unavailable", "address": f"127.0.0.1:{closed.getsockname()[1]}",
                       "host": "unavailable.test", "connections": 1, "idle_connections": 0,
                       "isolation": "execution", "failure_backoff_ms": 100}])
        status, body, headers = client(port, "/failed?old=1", "POST", body=b"fixture")
        self.assertEqual((status, body), (502, b"GET|source=connection|/failed?old=1"))
        self.assertEqual(dict(headers)["x-status"], "502")
        self.assertNotIn("x-success-only", dict(headers))
        status, _, headers = client(port, "/denied")
        self.assertEqual(status, 403)
        self.assertEqual(dict(headers)["x-status"], "403")
        self.assertIn("x-request-id", dict(headers))

    def test_connection_reset_cancels_an_awaited_authorization_child(self):
        entered = threading.Event()
        closed = threading.Event()

        class Origin(socketserver.BaseRequestHandler):
            def handle(self):
                with self.request.makefile("rb") as stream:
                    while stream.readline() not in (b"\r\n", b""):
                        pass
                    entered.set()
                    self.request.settimeout(2)
                    try:
                        if stream.read(1) == b"":
                            closed.set()
                    except (TimeoutError, ConnectionResetError):
                        pass

        origin = self.stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.stack.callback(origin.shutdown)
        port = gateway(self.stack, self.folder, [
            route("protected", path_prefix="/protected", content=local(body="private"),
                  http_policy={"authentication": {"request": {"target": "/check"}}}),
            route("check", path_prefix="/check", upstreams=["origin"], internal=True),
            route("public", path_prefix="/public", content=local(body="next")),
        ], limits={"requests": 1}, upstreams=[
            {"id": "origin", "address": f"127.0.0.1:{origin.server_address[1]}", "host": "origin.test",
             "connections": 1, "idle_connections": 0, "isolation": "cancel", "failure_backoff_ms": 100},
        ])
        with closing(socket.create_connection(("127.0.0.1", port), timeout=3)) as connection:
            connection.sendall(b"GET /protected HTTP/1.1\r\nHost: compat.test\r\n\r\n")
            self.assertTrue(entered.wait(2))
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.assertTrue(closed.wait(0.8), "child remained active until its own deadline")
        deadline = time.monotonic() + 1
        while True:
            result = client(port, "/public")[:2]
            if result == (200, b"next"):
                break
            self.assertLess(time.monotonic(), deadline, result)
            time.sleep(0.02)


    def test_static_terminal_destinations_and_fastcgi_control_header(self):
        from test_upstream_buffers import fixtures, record

        origins, proxy = fixtures(self.stack, ("http1", "fastcgi"), {})
        docroot = self.folder / "root"
        docroot.mkdir()
        base = {"type": "static", "root": str(docroot), "try_files": ["$uri"]}
        routes = proxy.pop("routes")
        fastcgi = routes.pop()
        fastcgi.pop("path_prefix")
        fastcgi.update(path_match="named", path_pattern="gateway", internal=True)
        common = {"name": "X-Execution-Target", "value_expression": "$uri|$args|$request_uri"}
        routes[0]["http_policy"] = {"response_add": [common]}
        fastcgi["http_policy"] = {"response_add": [common]}
        routes += [
            fastcgi,
            route("http-entry", path_prefix="/http-entry",
                  content={**base, "try_files_terminal": "/http1?channel=file"}),
            route("fastcgi-entry", path_prefix="/fastcgi-entry",
                  content={**base, "try_files_terminal": "@gateway"}),
            route("accelerate", path_prefix="/accelerate", upstreams=["fastcgi"],
                  application=fastcgi["application"], http_policy={"trust_upstream_redirect": True}),
            route("final", path_prefix="/final", internal=True,
                  content=local(body_expression="$request_method|$uri|$args|$request_uri")),
        ]

        def response(origin, header):
            source = origin.server.payloads[-1]
            payload = hashlib.sha256(source).hexdigest().encode() + b":" + str(len(source)).encode()
            if source == b"redirect":
                header += b"\r\nX-Accel-Redirect: /final?channel=fcgi"
            wire = header + f"\r\nContent-Length: {len(payload)}\r\n\r\n".encode() + payload
            try:
                origin.request.sendall(record(6, wire) + record(6) + record(3, bytes(8)))
            except (BrokenPipeError, ConnectionResetError):
                pass

        origins[1].send_response = response
        port = gateway(self.stack, self.folder, routes, **proxy)
        body = b"fixture"
        expected = hashlib.sha256(body).hexdigest().encode() + b":7"
        status, actual, headers = client(port, "/http-entry?old=1", "POST", body=body)
        self.assertEqual((status, actual), (200, expected))
        self.assertEqual(dict(headers)["x-execution-target"], "/http1|channel=file|/http-entry?old=1")
        status, actual, headers = client(port, "/fastcgi-entry?old=1", "POST", body=body)
        self.assertEqual((status, actual), (200, expected))
        self.assertEqual(dict(headers)["x-execution-target"], "/fastcgi-entry|old=1|/fastcgi-entry?old=1")
        status, actual, headers = client(port, "/accelerate?old=1", "POST", body=b"redirect")
        self.assertEqual((status, actual), (200, b"GET|/final|channel=fcgi|/accelerate?old=1"))
        self.assertNotIn("x-accel-redirect", dict(headers))


    def test_addition_streams_main_prefix_before_the_origin_finishes(self):
        release = threading.Event()
        self.addCleanup(release.set)

        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response_only(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", "8")
                self.send_header("ETag", '"fixture"')
                self.end_headers()
                self.wfile.write(b"head")
                self.wfile.flush()
                if release.wait(4):
                    self.wfile.write(b"tail")

            def log_message(self, *_):
                pass

        origin = self.stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.stack.callback(origin.shutdown)
        port = gateway(self.stack, self.folder, [
            route("page", path_prefix="/page", upstreams=["origin"],
                  http_policy={"addition": {"before": "/front", "after": "/end"}}),
            route("front", path_prefix="/front", internal=True, content=local(body="before-")),
            route("end", path_prefix="/end", internal=True, content=local(body="-after")),
        ], upstreams=[
            {"id": "origin", "address": f"127.0.0.1:{origin.server_port}", "host": "origin.test",
             "connections": 1, "idle_connections": 0, "isolation": "addition", "failure_backoff_ms": 100},
        ])
        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as connection:
            connection.request("GET", "/page", headers={"Host": "compat.test"})
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.getheader("ETag"), 'W/"fixture"')
            self.assertIsNone(response.getheader("Content-Length"))
            try:
                self.assertEqual(response.read(11), b"before-head")
            finally:
                release.set()
            self.assertEqual(response.read(), b"tail-after")


    def test_before_addition_releases_finite_parent_with_one_upstream_slot(self):
        seen = []
        freed = threading.Event()

        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                body = b"prefix-" if self.path == "/fragment" else b"parent"
                self.send_response_only(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.path == "/blocked":
                    freed.wait(4)
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

            def log_message(self, *_):
                pass

        origin = self.stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.stack.callback(origin.shutdown)
        self.addCleanup(freed.set)
        port = gateway(self.stack, self.folder, [
            route("page", path_prefix="/page", upstreams=["origin"],
                  http_policy={"addition": {"before": "/fragment"}}),
            route("fragment", path_prefix="/fragment", internal=True, upstreams=["origin"]),
            route("blocked", path_prefix="/blocked", upstreams=["origin"],
                  http_policy={"addition": {"before": "/fragment"}}),
        ], upstreams=[
            {"id": "origin", "address": f"127.0.0.1:{origin.server_port}", "host": "origin.test",
             "connections": 1, "idle_connections": 0, "isolation": "addition", "failure_backoff_ms": 100},
        ])
        for _ in range(3):
            self.assertEqual(client(port, "/page")[:2], (200, b"prefix-parent"))
        self.assertEqual(seen, ["/page", "/fragment"] * 3)
        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as connection:
            connection.request("GET", "/blocked", headers={"Host": "compat.test"})
            self.assertEqual(connection.getresponse().status, 200)
        freed.set()
        self.assertEqual(client(port, "/page")[:2], (200, b"prefix-parent"))


    def test_cached_internal_target_rechecks_destination_access(self):
        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response_only(200)
                if self.path == "/entry":
                    self.send_header("X-Accel-Redirect", "/restricted")
                    body = b"forward"
                else:
                    self.send_header("Cache-Control", "public, max-age=60")
                    body = b"retained"
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        origin = self.stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.stack.callback(origin.shutdown)
        port = gateway(self.stack, self.folder, [
            route("entry", path_prefix="/entry", upstreams=["origin"],
                  http_policy={"trust_upstream_redirect": True}),
            route("restricted", path_prefix="/restricted", internal=True, upstreams=["origin"],
                  allow_clients=["192.0.2.1/32"],
                  cache={"max_size": "128KiB", "max_entry_size": "8KiB", "max_entries": 3,
                         "max_fills": 4, "ttl": 10000}),
        ], real_ip={"trusted_proxies": ["127.0.0.1/32"]}, upstreams=[
            {"id": "origin", "address": f"127.0.0.1:{origin.server_port}", "host": "origin.test",
             "connections": 2, "idle_connections": 0, "isolation": "execution-cache", "failure_backoff_ms": 100},
        ])
        admitted = {"X-Forwarded-For": "192.0.2.1"}
        self.assertEqual(client(port, "/entry", headers=admitted)[:2], (200, b"retained"))
        deadline = time.monotonic() + 1.5
        while True:
            status, body, headers = client(port, "/entry", headers=admitted)
            self.assertEqual((status, body), (200, b"retained"))
            if "hit" in dict(headers).get("cache-status", ""):
                break
            self.assertLess(time.monotonic(), deadline, headers)
            time.sleep(0.02)
        self.assertEqual(client(port, "/entry", headers={"X-Forwarded-For": "192.0.2.2"})[0], 403)
        self.assertEqual(client(port, "/restricted", headers=admitted)[0], 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
