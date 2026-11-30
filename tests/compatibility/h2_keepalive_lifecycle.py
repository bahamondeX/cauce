#!/usr/bin/env python3
"""Observe SETTINGS, trailers, socket flags and GOAWAY on independent H2 TLS origins."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

from test_runtime_semantics import BIN, ROOT, RUNNER
from socket_keepalive import h2_origin

NODE = shutil.which("node")
NODE_FIXTURE = Path(__file__).with_name("h2_keepalive_origin.mjs")
NGINX = Path(os.environ["CAUCE_NGINX_REFERENCE"]).resolve()


def probe(protocol, directory):
    with ExitStack() as stack:
        client, reference, admin = RUNNER.available_ports(3)
        address, ca = h2_origin(stack, directory / "origin")
        proxy = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
        proxy["logs"]["enabled"] = False
        proxy.update(listen=f"127.0.0.1:{client}", admin=f"127.0.0.1:{admin}", upstreams=[
            {"id": pool, "address": address, "host": "backend.test", "protocol": "http2",
             "isolation": pool, "connections": 1, "idle_connections": 1, "failure_backoff_ms": 100,
             "tls": {"ca_file": str(ca), "server_name": "backend.test"}} for pool in ("primary", "unused")
        ], routes=[])
        locations = []
        for name, pool, keepalive in (("fresh-on", "primary", "on"), ("reuse-off", "primary", "off"),
                                      ("retire", "primary", "on"), ("after", "primary", "on"),
                                      ("fresh-off", "unused", "off")):
            path = "/" + name
            proxy["routes"].append({"id": name, "host": "compat.test", "path_prefix": path,
                                    "upstreams": [pool], "http_policy": {"upstream": {
                                        "socket_keepalive": keepalive}}})
            scheme = "grpcs" if protocol == "grpc" else "https"
            h2 = "proxy_http_version 2;" if protocol == "proxy" else ""
            locations.append(f"location = {path} {{ {protocol}_pass {scheme}://{pool}; "
                             f"{h2} {protocol}_socket_keepalive {keepalive}; }}")

        (directory / "logs").mkdir()
        cauce_config = directory / "cauce.yaml"
        cauce_config.write_text(json.dumps({"version": 1, "proxy": proxy}))
        nginx_config = directory / "nginx.conf"
        nginx_config.write_text(f"""
            daemon off; master_process off; pid nginx.pid; error_log stderr;
            events {{ worker_connections 64; }}
            http {{
                upstream primary {{ server {address}; keepalive 1; }}
                upstream unused {{ server {address}; keepalive 1; }}
                server {{
                    listen 127.0.0.1:{reference}; http2 on; server_name compat.test;
                    {protocol}_ssl_server_name on;
                    {protocol}_ssl_name backend.test;
                    {protocol}_ssl_verify on;
                    {protocol}_ssl_trusted_certificate "{ca}";
                    {" ".join(locations)}
                }}
            }}
        """)
        stack.enter_context(RUNNER.launch(BIN, [cauce_config], client, directory))
        stack.enter_context(RUNNER.launch(NGINX, ["-p", str(directory), "-c", str(nginx_config)],
                                          reference, directory))
        observations = {}
        for engine, port in (("cauce", client), ("nginx", reference)):
            rows = json.loads(subprocess.check_output([NODE, NODE_FIXTURE, "client", str(port), protocol],
                                                      cwd=directory, timeout=15))
            results = []
            for row in rows:
                headers = row["headers"]
                results.append({"path": row["path"], "status": headers[":status"], "body_hex": row["body_hex"],
                                "trailers": row["trailers"], **{key: headers.get("x-fixture-" + key)
                                    for key in ("session", "stream", "keepalive", "settings-ack")}})
            assert all(row["status"] == 200 for row in results), results
            assert any(row["settings-ack"] == "true" for row in results), results
            assert all(row["body_hex"] == ("00000000012a" if protocol == "grpc" else "2a")
                       for row in results), results
            if protocol == "grpc":
                assert all(row["trailers"].get("grpc-status") == "0" for row in results), results
            assert results[0]["keepalive"] == "on" and results[4]["keepalive"] == "off", results
            assert results[2]["session"] != results[3]["session"], results
            observations[engine] = results
        return observations


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="h2-keepalive-", dir=ROOT / "work") as work:
        summary = {}
        for protocol in ("proxy", "grpc"):
            directory = Path(work) / protocol
            directory.mkdir()
            summary[protocol] = probe(protocol, directory)
        summary["identity"] = {"node": subprocess.check_output([NODE, "--version"], text=True).strip(),
                               "cauce_sha256": RUNNER.digest(BIN), "nginx_sha256": RUNNER.digest(NGINX)}
        print(json.dumps(summary, indent=2))
