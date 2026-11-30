"""Standalone real-socket tests for Cauce-specific safety and execution behavior."""
import importlib.util
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socketserver
import threading
import time
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("compat_runner", ROOT / "scripts/nginx-compatibility.py")
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)
BIN = Path(os.environ["CAUCE_BIN"]).resolve()


def route(name, **configuration):
    return {"id": name, "host": "compat.test", **configuration}


def local(status=200, **settings):
    return {"type": "direct", "status": status, **settings}


class SemanticRuntime(unittest.TestCase):
    def run_gateway(self, definitions, requests, proxy=None):
        folder = ROOT / "work/compatibility-tests"
        folder.mkdir(parents=True, exist_ok=True)
        with ExitStack() as stack:
            work = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=folder)))
            data_port, admin = RUNNER.available_ports(2)
            config = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
            config.update(listen=f"127.0.0.1:{data_port}", admin=f"127.0.0.1:{admin}", upstreams=[],
                          routes=definitions)
            config.update(proxy or {})
            config["logs"]["enabled"] = False
            path = work / "cauce.yaml"
            path.write_text(json.dumps({"version": 1, "proxy": config}))
            stack.enter_context(RUNNER.launch(BIN, [path], data_port, work))
            for target, status, body in requests:
                with self.subTest(target=target):
                    actual, _, raw = RUNNER.observe(data_port, {"target": target})
                    self.assertEqual(actual["status"], status)
                    if body is not None:
                        self.assertEqual(actual["body_base64"], RUNNER.base64.b64encode(body.encode()).decode(), raw)

    def test_regex_error_fails_closed_and_capture_cannot_outlive_rewrite(self):
        self.run_gateway([
            route("base", path_prefix="/", content=local(body="less restrictive")),
            route("pc", path_match="regex", regex_engine="pcre2", path_pattern=r"(*NO_START_OPT)^/bad/(a+)+/?$",
                  internal=True, content=local(body="guarded")),
            route("entry", path_match="regex", regex_engine="pcre2", path_pattern=r"^/entry/(?<word>[a-z]+)$",
                  action={"kind": "rewrite_expression", "target_expression": "/destination/$word"}),
            route("destination", path_prefix="/destination", content=local(body_expression="$uri|$word|$1")),
            route("header", path_prefix="/header", content=local(body="bad header"),
                  headers={"response_add": [{"name": "X-Expansion", "value_expression": "$args" * 5}]}),
            route("loop", path_prefix="/loop", action={"kind": "rewrite", "target": "/loop"}),
        ], [
            ("/bad/" + "a" * 100 + "!", 500, None),
            ("/bad/aaa", 404, None),
            ("/entry/test", 200, "/destination/test||"),
            ("/header?" + "a" * 1000, 500, None),
            ("/loop", 500, None),
        ])

    def test_common_deadline_limits_http_and_scgi(self):
        class Origin(socketserver.BaseRequestHandler):
            def handle(self):
                with self.request.makefile("rb") as stream:
                    first = stream.read(1)
                    if first == b"G":
                        while stream.readline() not in (b"\r\n", b""):
                            pass
                        head = b"HTTP/1.1 200 OK\r\nConnection: close"
                    elif first.isdigit():
                        length = bytearray(first)
                        while (char := stream.read(1)).isdigit():
                            length.extend(char)
                        if char != b":" or not stream.read(int(length) + 1).endswith(b","):
                            return
                        head = b"Status: 200 OK"
                    else:
                        return
                time.sleep(0.18)
                try:
                    self.request.sendall(head + b"\r\nContent-Length: 2\r\n\r\nok")
                except (BrokenPipeError, ConnectionResetError):
                    pass

        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin) as backend:
            server = threading.Thread(target=backend.serve_forever, daemon=True)
            server.start()
            try:
                upstreams = [{"id": protocol, "address": f"127.0.0.1:{backend.server_address[1]}",
                              "host": "upstream.test", "isolation": protocol, "connections": 4,
                              "idle_connections": 0, "failure_backoff_ms": 100, "protocol": protocol}
                             for protocol in ("http1", "scgi")]
                routes = []
                for protocol in ("http1", "scgi"):
                    adapter = {"application": {}} if protocol == "scgi" else {}
                    for mode in ("tight", "loose"):
                        policy = {"http_policy": {"upstream": {"response_headers_ms": "800ms"}}} if mode == "loose" else {}
                        name = f"{protocol}-{mode}"
                        routes.append(route(name, path_prefix=f"/{name}", upstreams=[protocol], **adapter, **policy))
                upstream = {"upstreams": upstreams, "http_policy": {"upstream": {"response_headers_ms": "25ms"}}}
                self.run_gateway(routes, [
                    ("/http1-loose", 200, "ok"), ("/scgi-loose", 200, "ok"),
                    ("/http1-tight", 504, None), ("/scgi-tight", 504, None),
                ], upstream)
            finally:
                backend.shutdown()
                server.join()


if __name__ == "__main__":
    unittest.main()
