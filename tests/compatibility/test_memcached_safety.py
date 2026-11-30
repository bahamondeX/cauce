"""Verify independent malformed origins and downstream cancellation."""

import argparse
from contextlib import ExitStack, closing
import hashlib
import http.client
import json
from pathlib import Path
import socket
import sys
import threading
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from memcached import frame, origin, ports
from test_unix_ingress import serve, wait_log


def run(binary, folder):
    gateway, admin = ports(2)
    responses = {
        b"broken-tail": b"VALUE broken-tail 0 3\r\nxyz\r\nERR\r\n",
        b"wrong-length": b"VALUE wrong-length 0 2\r\nxyz\r\nEND\r\n",
        b"oversized": b"VALUE oversized 0 33\r\n" + b"x" * 33 + b"\r\nEND\r\n",
        b"ambiguous": frame(b"ambiguous", b"xyz") + frame(b"ambiguous", b"abc"),
        b"bad-flags": b"VALUE bad-flags -1 3\r\nxyz\r\nEND\r\n",
        b"truncated": b"VALUE truncated 0 3\r\nx",
        b"empty": frame(b"empty", b""),
        b"a%0D%0Aget%20b": frame(b"a%0D%0Aget%20b", b"isolated"),
    }
    recorded = []
    def reply(key, *_):
        recorded.append(key.decode("ascii"))
        return responses.get(key, b"END\r\n")

    upstream_connected = threading.Event()
    upstream_closed = threading.Event()
    observations = {}
    with ExitStack() as resources:
        malformed = origin(resources, reply)
        pending = resources.enter_context(closing(socket.socket()))
        pending.bind(("127.0.0.1", 0))
        pending.listen()
        pending.settimeout(3)

        def watch():
            with pending.accept()[0] as connection:
                connection.settimeout(2)
                with connection.makefile("rb") as wire:
                    if wire.readline(257) == b"get cancel\r\n":
                        upstream_connected.set()
                    if not wire.read(1):
                        upstream_closed.set()
        worker = threading.Thread(target=watch, daemon=True)
        worker.start()
        config = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
        config["logs"]["enabled"] = False
        config["limits"]["request_ms"] = 4000
        config["limits"]["headers_ms"] = 3500
        config.update(listen=f"127.0.0.1:{gateway}", admin=f"127.0.0.1:{admin}", upstreams=[], routes=[])
        for target, port in [("malformed", malformed), ("pending", pending.getsockname()[1])]:
            config["upstreams"].append({
                "id": target, "address": f"127.0.0.1:{port}", "host": "cache.test",
                "protocol": "memcached", "isolation": "safety", "connections": 1,
                "idle_connections": 0, "failure_backoff_ms": 1,
            })
        config["variables"] = {"unsafe_key": "a\r\nget b"}
        keys = {key.decode(): key.decode() for key in responses if not key.startswith(b"a%")}
        keys.update(unsafe="$unsafe_key", cancel="cancel", key_limit="x" * 251)
        for target, key in keys.items():
            config["routes"].append({"id": target, "host": "compat.test", "path_match": "exact",
                "path_prefix": f"/{target}", "memcached_key": key,
                "upstreams": ["pending" if target == "cancel" else "malformed"],
                "http_policy": {"memcached": {"max_value_bytes": 32}}})
        config_path = folder / "gateway.yaml"
        config_path.write_text(json.dumps({"version": 1, "proxy": config}))
        process = resources.enter_context(serve(binary, config_path, folder))
        wait_log(process, folder / "gateway.log", '"event":"started"')
        with closing(http.client.HTTPConnection("127.0.0.1", gateway, timeout=3)) as client:
            for target in keys:
                if target == "cancel":
                    continue
                client.request("GET", f"/{target}", headers={"Host": "compat.test"})
                answer = client.getresponse()
                body = answer.read()
                expected = (200 if target in {"empty", "unsafe"} else 400 if target == "key_limit" else 502)
                assert answer.status == expected, (target, answer.status, body)
                if target == "empty":
                    assert body == b""
                elif target == "unsafe":
                    assert body == b"isolated"
                observations[target] = {"status": answer.status, "body_hex": body.hex()}
        assert recorded == [key.decode() for key in responses], recorded
        with socket.create_connection(("127.0.0.1", gateway), 2) as client:
            client.sendall(b"GET /cancel HTTP/1.1\r\nHost: compat.test\r\n\r\n")
            assert upstream_connected.wait(2)
        assert upstream_closed.wait(2), "downstream disconnect did not close the in-flight origin"
        worker.join(timeout=1)
        observations["cancellation"] = "upstream closed before request and header deadlines"
        observations["commands"] = recorded
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cauce", required=True, type=Path)
    args = parser.parse_args()
    fixture_root = ROOT / "work/compatibility-tests"
    fixture_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mc-safety-", dir=fixture_root) as directory:
        observations = run(args.cauce.resolve(strict=True), Path(directory))
    with args.cauce.open("rb") as stream:
        identity = hashlib.file_digest(stream, "sha256").hexdigest()
    print(json.dumps({"cauce_sha256": identity, "observations": observations}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
