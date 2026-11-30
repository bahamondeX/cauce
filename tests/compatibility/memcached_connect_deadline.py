#!/usr/bin/env python3
"""Compare Memcached connect timeout with a saturated loopback accept queue."""

import argparse
import contextlib
import hashlib
import http.client
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import tomllib

from memcached import ports
from test_unix_ingress import ROOT, serve, wait_log


def saturated_origin(resources):
    listener = resources.enter_context(socket.socket())
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    for _ in range(16):
        try:
            connection = socket.create_connection(listener.getsockname(), timeout=0.15)
        except TimeoutError:
            return listener.getsockname()[1]
        resources.enter_context(connection)
    raise RuntimeError("loopback listener did not reach a saturated TCP accept queue")


def request(port):
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as client:
        began = time.monotonic()
        client.request("GET", "/", headers={"Host": "compat.test"})
        response = client.getresponse()
        response.read()
        return {"status": response.status, "elapsed_ms": round((time.monotonic() - began) * 1000, 3)}


def digest(path):
    with path.open("rb") as binary:
        return hashlib.file_digest(binary, "sha256").hexdigest()


def exercise(cauce, nginx, directory):
    cauce_port, nginx_port, admin_port = ports(3)
    with contextlib.ExitStack() as resources:
        origin = saturated_origin(resources)
        config = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
        config["logs"]["enabled"] = False
        config.update(
            listen=f"127.0.0.1:{cauce_port}", admin=f"127.0.0.1:{admin_port}",
            upstreams=[{
                "id": "pending", "address": f"127.0.0.1:{origin}", "host": "cache.test",
                "protocol": "memcached", "isolation": "deadline", "connections": 4,
                "idle_connections": 0, "failure_backoff_ms": 1,
            }],
            routes=[{
                "id": "deadline", "host": "compat.test", "path_prefix": "/", "memcached_key": "key",
                "upstreams": ["pending"], "http_policy": {"upstream": {"connect_ms": 150, "read_idle_ms": 1500}},
            }],
        )
        config_path = directory / "cauce.yaml"
        config_path.write_text(json.dumps({"version": 1, "proxy": config}))
        proxy = resources.enter_context(serve(cauce, config_path, directory))
        wait_log(proxy, directory / "gateway.log", '"event":"started"')
        reference = directory / "nginx.conf"
        reference.write_text(f"""daemon off;
master_process off;
pid nginx.pid;
error_log stderr notice;
events {{ worker_connections 32; }}
http {{
    access_log off;
    client_body_temp_path client_body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    server {{
        listen 127.0.0.1:{nginx_port};
        location / {{
            set $memcached_key key;
            memcached_pass 127.0.0.1:{origin};
            memcached_connect_timeout 150ms;
            memcached_read_timeout 1500ms;
        }}
    }}
}}
""")
        reference_log = directory / "nginx.log"
        with reference_log.open("w") as log, subprocess.Popen(
            [nginx, "-p", str(directory), "-c", str(reference), "-e", "stderr"],
            stdout=log, stderr=log,
        ) as child:
            try:
                wait_log(child, reference_log, "nginx/1.30.8")
                outcomes = {"nginx": request(nginx_port), "cauce": request(cauce_port)}
            finally:
                child.terminate()
                child.wait(timeout=6)
        for engine, result in outcomes.items():
            assert result["status"] == 504 and 120 <= result["elapsed_ms"] < 750, (engine, result)
        return outcomes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cauce", required=True, type=Path)
    parser.add_argument("--nginx", required=True, type=Path)
    args = parser.parse_args()
    binaries = {name: getattr(args, name).resolve(strict=True) for name in ("cauce", "nginx")}
    with tempfile.TemporaryDirectory(prefix="memcached-deadline-") as tmp:
        outcomes = exercise(binaries["cauce"], binaries["nginx"], Path(tmp))
    print(json.dumps({
        "registration": "ngx_http_memcached_module.memcached_connect_timeout",
        "configured_ms": 150,
        "observed": outcomes,
        "sha256": {name: digest(path) for name, path in binaries.items()},
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
