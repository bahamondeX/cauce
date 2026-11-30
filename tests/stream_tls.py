#!/usr/bin/env python3
"""Compare Stream TLS termination and verified re-encryption against local nginx."""
import contextlib
import json
import os
import signal
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from content_handlers import settings, wait
from integration import BIN, port
from tls_gateway import issue, openssl


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(3)
            with self.server.tls.wrap_socket(self.request, server_side=True) as connection:
                name = dict(item for group in connection.getpeercert()["subject"] for item in group)["commonName"]
                data = connection.recv(20)
                if data:
                    self.server.protocols.append(connection.selected_alpn_protocol())
                    self.server.ciphers.append(connection.cipher()[0])
                    connection.sendall(name.encode() + b":" + data)
                    connection.unwrap().close()
        except (ssl.SSLError, OSError):
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


def stop(process):
    if process.poll() is None:
        process.terminate()
    process.wait(timeout=8)


class StreamTls(unittest.TestCase):
    def test_stream_tls(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as stack:
            directory = Path(temp)
            for ca in ("trusted", "other"):
                openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", f"/CN={ca}", "-addext", "basicConstraints=critical,CA:TRUE",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
                        "-keyout", f"{ca}-key.pem", "-out", f"{ca}.pem")
            issue(directory, 1, "default", "trusted", "serverAuth", "default.test")
            issue(directory, 2, "alternate", "trusted", "serverAuth", "named.test")
            issue(directory, 3, "backend", "trusted", "serverAuth", "backend.test")
            issue(directory, 4, "client", "trusted", "clientAuth")
            issue(directory, 5, "upstream-client", "trusted", "clientAuth")
            issue(directory, 6, "untrusted", "other", "clientAuth")
            issue(directory, 7, "rotation", "trusted", "serverAuth", "default.test")
            origin = stack.enter_context(Server(("127.0.0.1", 0), Echo))
            origin.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            origin.tls.load_cert_chain(directory / "backend.pem", directory / "backend-key.pem")
            origin.tls.load_verify_locations(directory / "trusted.pem")
            origin.tls.verify_mode = ssl.CERT_REQUIRED
            origin.tls.set_alpn_protocols(["upstream.test"])
            origin.protocols = []
            origin.ciphers = []
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            stack.callback(origin.shutdown)
            backend_port = origin.server_address[1]
            good, bad, resumable, process, log = self.start_cauce(directory, stack, backend_port)
            self.exercise(directory, good, bad)
            self.assertEqual(origin.protocols, ["upstream.test"] * 3)
            self.assertEqual(origin.ciphers, ["TLS_AES_128_GCM_SHA256"] * 3)
            with socket.create_connection(("127.0.0.1", good), timeout=2) as stalled:
                self.assertEqual(stalled.recv(1), b"")
            nginx = os.environ.get("NGINX")
            if nginx:
                version = subprocess.run([nginx, "-v"], check=True, capture_output=True).stderr
                self.assertEqual(version.strip(), b"nginx version: nginx/1.30.8")
                reference_good, reference_bad, reference_resumable = self.start_nginx(
                    nginx, directory, stack, backend_port
                )
                self.exercise(directory, reference_good, reference_bad)
                self.exercise_resumption(directory, reference_resumable, reference_good)
                print("NGINX 1.30.8 and Cauce matched SNI, mTLS, and upstream hostname verification")
            self.exercise_resumption(directory, resumable, good)
            self.exercise_rotation(directory, resumable, process, log)

    def exercise_resumption(self, directory, enabled, disabled):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for listen, resumable in ((enabled, True), (disabled, False)):
                with self.subTest(version=version, resumption=resumable):
                    context = ssl.create_default_context(cafile=directory / "trusted.pem")
                    context.load_cert_chain(directory / "client.pem", directory / "client-key.pem")
                    context.minimum_version = context.maximum_version = version
                    session = None
                    for reused in (False, resumable):
                        with socket.create_connection(("127.0.0.1", listen), timeout=3) as raw:
                            with context.wrap_socket(raw, server_hostname="default.test", session=session) as client:
                                self.assertEqual(client.session_reused, reused)
                                client.sendall(b"session")
                                self.assertEqual(client.recv(128), b"upstream-client:session")
                                session = client.session

    def exercise_rotation(self, directory, port, process, log):
        client = ssl.create_default_context(cafile=directory / "trusted.pem")
        client.load_cert_chain(directory / "client.pem", directory / "client-key.pem")

        def dial(session=None):
            raw = socket.create_connection(("127.0.0.1", port), timeout=3)
            try:
                return client.wrap_socket(raw, server_hostname="default.test", session=session)
            except BaseException:
                raw.close()
                raise

        def exchange(connection):
            connection.sendall(b"probe")
            self.assertEqual(connection.recv(128), b"upstream-client:probe")

        with dial() as ticket_connection:
            exchange(ticket_connection)
            previous_session = ticket_connection.session
            self.assertTrue(previous_session.has_ticket)
        with dial() as retained:
            old = retained.getpeercert(binary_form=True)
            (directory / "rotation.pem").replace(directory / "default.pem")
            process.send_signal(signal.SIGHUP)
            wait(log, '"reload_rejected"', process)
            with dial() as rollback:
                self.assertEqual(rollback.getpeercert(binary_form=True), old)
                exchange(rollback)

            (directory / "rotation-key.pem").replace(directory / "default-key.pem")
            process.send_signal(signal.SIGHUP)
            wait(log, '"config_version":2', process)
            with dial(previous_session) as changed:
                self.assertFalse(changed.session_reused)
                self.assertNotEqual(changed.getpeercert(binary_form=True), old)
                exchange(changed)
            exchange(retained)

    def exchange(self, directory, listen, name, credentials, tls12_cipher=None):
        context = ssl.create_default_context(cafile=directory / "trusted.pem")
        context.set_alpn_protocols(["secondary.test", "primary.test"])
        if tls12_cipher:
            context.maximum_version = ssl.TLSVersion.TLSv1_2
            context.set_ciphers(tls12_cipher)
        if credentials:
            context.load_cert_chain(directory / f"{credentials}.pem", directory / f"{credentials}-key.pem")
        with socket.create_connection(("127.0.0.1", listen), timeout=2) as raw:
            with context.wrap_socket(raw, server_hostname=name) as connection:
                self.assertEqual(connection.selected_alpn_protocol(), "primary.test")
                if tls12_cipher:
                    self.assertEqual(connection.cipher()[0], tls12_cipher)
                connection.sendall(b"payload")
                return connection.recv(128)

    def exercise(self, directory, good, bad):
        self.assertEqual(self.exchange(directory, good, "default.test", "client"), b"upstream-client:payload")
        self.assertEqual(self.exchange(directory, good, "named.test", "client"), b"upstream-client:payload")
        self.assertEqual(
            self.exchange(directory, good, "default.test", "client", "ECDHE-RSA-AES128-GCM-SHA256"),
            b"upstream-client:payload",
        )
        with self.assertRaises(ssl.SSLError):
            self.exchange(directory, good, "default.test", "client", "ECDHE-RSA-AES256-GCM-SHA384")
        context = ssl.create_default_context(cafile=directory / "trusted.pem")
        context.load_cert_chain(directory / "client.pem", directory / "client-key.pem")
        context.set_alpn_protocols(["unsupported.test"])
        with socket.create_connection(("127.0.0.1", good), timeout=2) as raw:
            with self.assertRaises(ssl.SSLError):
                context.wrap_socket(raw, server_hostname="default.test")
        for credentials in (None, "untrusted"):
            try:
                self.assertEqual(self.exchange(directory, good, "default.test", credentials), b"")
            except (ConnectionError, ssl.SSLError):
                pass
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.exchange(directory, good, "uncovered.test", "client")
        try:
            self.assertEqual(self.exchange(directory, bad, "default.test", "client"), b"")
        except (ConnectionError, ssl.SSLError):
            pass

    def start_cauce(self, directory, stack, backend):
        good, bad, resumable = port(), port(), port()
        config = settings()
        config.pop("listen")
        config.update(admin=f"127.0.0.1:{port()}", upstreams=[], routes=[])
        suites = ["TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
        def upstream(id, hostname):
            return dict(id=id, endpoints=[dict(address=f"127.0.0.1:{backend}")],
                        tls_alpn=["upstream.test"],
                        tls=dict(server_name=hostname, ca_file="trusted.pem", cipher_suites=suites,
                                 client_certificate=dict(cert_file="upstream-client.pem", key_file="upstream-client-key.pem")))
        tls = dict(cert_file="default.pem", key_file="default-key.pem", client_ca_file="trusted.pem",
                   sni={"named.test": dict(cert_file="alternate.pem", key_file="alternate-key.pem")},
                   session_resumption=False, cipher_suites=suites)
        config["stream"] = {
            "upstreams": [upstream("echo", "backend.test"), upstream("bad", "wrong.test")],
            "tcp": [
                dict(listen=f"127.0.0.1:{good}", upstream="echo", tls=tls,
                     tls_alpn=["primary.test", "secondary.test"], tls_handshake_timeout="300ms"),
                dict(listen=f"127.0.0.1:{bad}", upstream="bad", tls=tls,
                     tls_alpn=["primary.test", "secondary.test"], tls_handshake_timeout="300ms"),
                dict(listen=f"127.0.0.1:{resumable}", upstream="echo",
                     tls={**tls, "session_resumption": True}, tls_handshake_timeout="300ms"),
            ],
        }
        path = directory / "cauce.yaml"
        path.write_text(json.dumps({"version": 1, "proxy": config}))
        subprocess.run([BIN, "check", path], check=True, cwd=directory)
        invalid = directory / "unsupported-cipher.yaml"
        tls["cipher_suites"] = ["TLS_RSA_WITH_AES_128_GCM_SHA256"]
        invalid.write_text(json.dumps({"version": 1, "proxy": config}))
        result = subprocess.run([BIN, "check", invalid], capture_output=True, text=True, cwd=directory)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsupported TLS cipher suite", result.stderr)
        log = directory / "cauce.log"
        with log.open("w") as output:
            process = subprocess.Popen([BIN, path], cwd=directory, stderr=output)
        stack.callback(stop, process)
        wait(log, '"started"', process)
        return good, bad, resumable, process, log

    def start_nginx(self, nginx, directory, stack, backend):
        good, bad, resumable = port(), port(), port()
        path = directory / "nginx.conf"
        def server(listen, cert, name, upstream_name, default="", sessions=False):
            return f"""
                server {{
                    listen 127.0.0.1:{listen} ssl {default};
                    server_name {name};
                    ssl_certificate {cert}.pem;
                    ssl_certificate_key {cert}-key.pem;
                    ssl_verify_client on;
                    ssl_alpn primary.test secondary.test;
                    ssl_protocols TLSv1.2 TLSv1.3;
                    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;
                    ssl_session_cache {"builtin:1000" if sessions else "off"};
                    ssl_session_tickets {"on" if sessions else "off"};
                    ssl_client_certificate trusted.pem;
                    proxy_pass 127.0.0.1:{backend};
                    proxy_ssl on;
                    proxy_ssl_verify on;
                    proxy_ssl_server_name on;
                    proxy_ssl_name {upstream_name};
                    proxy_ssl_trusted_certificate trusted.pem;
                    proxy_ssl_certificate upstream-client.pem;
                    proxy_ssl_certificate_key upstream-client-key.pem;
                }}
            """
        path.write_text("daemon off; master_process off; error_log stderr notice; pid reference.pid; "
                        "events {} stream {" + server(good, "default", "default.test", "backend.test", "default_server")
                        + server(good, "alternate", "named.test", "backend.test")
                        + server(bad, "default", "default.test", "wrong.test")
                        + server(resumable, "default", "default.test", "backend.test", sessions=True) + "}")
        log = directory / "reference.log"
        with log.open("w") as output:
            process = subprocess.Popen([nginx, "-p", str(directory), "-c", str(path)], cwd=directory, stderr=output,
                                       env={key: value for key, value in os.environ.items() if key != "NGINX"})
        stack.callback(stop, process)
        wait(log, "event method", process)
        return good, bad, resumable


if __name__ == "__main__":
    unittest.main(verbosity=2)
