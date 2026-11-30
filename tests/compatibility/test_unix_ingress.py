"""Exercise the Unix listener through the shipped HTTP entry point."""

import argparse
from contextlib import ExitStack, closing, contextmanager
import hashlib
import http.client
import json
from pathlib import Path
import signal
import socket
import stat
import subprocess
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[2]


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("compat.test", timeout=3)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))


def read(conn, target, **kwargs):
    conn.request("GET", target, **kwargs)
    response = conn.getresponse()
    return response.status, response.read()


@contextmanager
def serve(binary, config, directory):
    with (directory / "gateway.log").open("wb") as log:
        process = subprocess.Popen([binary, config], cwd=directory, stdout=log, stderr=log)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(6)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def wait_log(process, log, event):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        if event in log.read_text():
            return
        if process.poll() is not None:
            break
        time.sleep(0.02)
    raise RuntimeError(f"{event} missing: {log.read_text()}")


def direct(ident, target, body, **fields):
    return {
        "id": ident, "host": "compat.test", "path_match": "exact", "path_prefix": target,
        "content": {"type": "direct", "status": 200, "body": body}, **fields,
    }


def run(binary, directory):
    path = directory / "s"
    log = directory / "gateway.log"
    config_path = directory / "gateway.yaml"
    config = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
    config.pop("listen")
    with socket.socket() as bind:
        bind.bind(("127.0.0.1", 0))
        config["admin"] = f"127.0.0.1:{bind.getsockname()[1]}"
    config["logs"]["enabled"] = False
    config["limits"].update(client_headers_ms=250, max_headers=8, max_body_bytes=16, shutdown_ms=1000)
    config["max_connections_per_peer"] = 1
    config["unix_listeners"] = [{"path": str(path), "mode": 0o660}]
    config["real_ip"] = {"trusted_proxies": ["127.0.0.1/32"]}
    config["upstreams"] = []
    config["routes"] = [
        direct("identity", "/", "", content={
            "type": "direct", "status": 200, "body_expression": "$remote_addr/$socket_peer"}),
        direct("permit", "/permit", "ok"),
        direct("allowlist", "/allowlist", "blocked", allow_clients=["127.0.0.0/8"],
               http_policy={
                   "access": {"rules": [{"action": "allow", "network": "unix:"}]},
                   "authentication": {"satisfy": "any", "request": {"target": "/child"}},
               }),
        direct("child", "/child", "", internal=True,
               content={"type": "direct", "status": 204, "body": ""}),
    ]

    def write():
        staged = config_path.with_suffix(".new")
        staged.write_text(json.dumps({"version": 1, "proxy": config}))
        staged.replace(config_path)

    def rejected(message):
        write()
        result = subprocess.run([binary, config_path], cwd=directory, capture_output=True, text=True, timeout=4)
        assert result.returncode != 0 and message in result.stderr, result.stderr
        return {"exit_status": result.returncode, "diagnostic": result.stderr.strip()}

    results = {}
    path.write_text("keep")
    results["ordinary_file_collision"] = rejected("path must be vacant")
    assert path.read_text() == "keep"
    path.unlink()
    target = directory / "target"
    target.write_text("keep link target")
    path.symlink_to(target)
    results["symlink_collision"] = rejected("path must be vacant")
    assert path.is_symlink() and target.read_text() == "keep link target"
    path.unlink()
    with socket.socket(socket.AF_UNIX) as foreign:
        foreign.bind(str(path))
        foreign.listen()
        identity = path.stat().st_ino
        results["independent_socket_collision"] = rejected("path must be vacant")
        assert path.stat().st_ino == identity
    path.unlink()

    original_path = str(path)
    for label, invalid in (("relative_path", "relative.sock"),
                           ("parent_traversal", str(directory) + "/../s")):
        config["unix_listeners"][0]["path"] = invalid
        results[label] = rejected("path must be absolute and normalized")
    config["unix_listeners"][0]["path"] = original_path
    unsafe = directory / "unsafe"
    unsafe.mkdir()
    unsafe.chmod(0o777)
    config["unix_listeners"][0]["path"] = str(unsafe / "s")
    results["unsafe_ancestor"] = rejected("no group or other write permission")
    assert not (unsafe / "s").exists()
    config["unix_listeners"][0]["path"] = original_path

    write()
    with serve(binary, config_path, directory) as gateway, ExitStack() as controls:
        wait_log(gateway, log, '"event":"started"')
        before = path.stat()
        assert stat.S_ISSOCK(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o660
        results["published_mode"] = oct(stat.S_IMODE(before.st_mode))
        conn = UnixHTTP(path)
        controls.callback(conn.close)
        status, body = read(conn, "/", headers={"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"})
        assert (status, body) == (200, b"unix:/unix:"), (status, body)
        results["typed_identity"] = {"status": status, "body": body.decode()}
        assert read(conn, "/allowlist", headers={"X-Forwarded-For": "127.0.0.1"})[0] == 403
        results["mandatory_allowlist_over_satisfy_any"] = 403
        rejected_conn = UnixHTTP(path)
        with closing(rejected_conn):
            try:
                read(rejected_conn, "/permit")
            except (ConnectionError, http.client.RemoteDisconnected):
                results["unix_peer_admission"] = "second connection rejected"
            else:
                raise AssertionError("second concurrent Unix peer connection accepted")

        original_socket = conn.sock
        config["routes"][1]["content"]["body"] = "reloaded"
        write()
        gateway.send_signal(signal.SIGHUP)
        wait_log(gateway, log, '"event":"reloaded"')
        assert read(conn, "/permit") == (200, b"reloaded")
        assert conn.sock is original_socket and path.stat().st_ino == before.st_ino
        results["retained_reload"] = {"same_socket_inode": True, "same_connection": True}
        conn.close()

        def raw(payload):
            with socket.socket(socket.AF_UNIX) as wire:
                wire.settimeout(3)
                wire.connect(str(path))
                wire.sendall(payload)
                try:
                    return wire.recv(4096).split(b"\r\n", 1)[0]
                except ConnectionResetError:
                    return b""

        oversized = raw(b"POST /permit HTTP/1.1\r\nHost: compat.test\r\nContent-Length: 17\r\nConnection: close\r\n\r\n")
        assert oversized.startswith(b"HTTP/1.1 413"), oversized
        results["body_limit"] = oversized.decode()
        malformed = raw(b"POST /permit HTTP/1.1\r\nHost: compat.test\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n")
        assert malformed.startswith(b"HTTP/1.1 400"), malformed
        results["ambiguous_body_framing"] = malformed.decode()
        headers = raw(b"GET /permit HTTP/1.1\r\nHost: compat.test\r\n" + b"X-A: x\r\n" * 12 + b"\r\n")
        assert headers.startswith(b"HTTP/1.1 431"), headers
        results["header_limit"] = headers.decode()
        stalled = raw(b"GET /permit HTTP/1.1\r\n")
        assert not stalled or stalled.startswith(b"HTTP/1.1 408"), stalled
        results["header_timeout"] = stalled.decode() or "closed"
        gateway.terminate()
        assert gateway.wait(timeout=6) == 0
    assert not path.exists()
    results["shutdown_cleanup"] = True

    with serve(binary, config_path, directory) as gateway:
        wait_log(gateway, log, '"event":"started"')
        path.unlink()
        path.write_text("replacement")
        gateway.send_signal(signal.SIGHUP)
        wait_log(gateway, log, '"reason":"unix_listener_identity"')
        gateway.terminate()
        assert gateway.wait(timeout=6) == 0
    assert path.read_text() == "replacement"
    results["replacement_preserved_and_reload_rejected"] = True
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cauce", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ui-", dir=ROOT / "work") as temporary:
        observations = run(args.cauce.resolve(strict=True), Path(temporary))
    with args.cauce.open("rb") as executable:
        identity = hashlib.file_digest(executable, "sha256").hexdigest()
    print(json.dumps({"cauce_sha256": identity, "observations": observations}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
