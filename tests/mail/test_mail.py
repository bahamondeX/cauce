#!/usr/bin/env python3
"""Socket security gates and Postfix/Dovecot interoperability."""
import base64
from collections import Counter
import contextlib
import hashlib
import http.client
import http.server
import imaplib
import json
import os
from pathlib import Path
import poplib
import signal
import socket
import smtplib
import socketserver
import ssl
import threading
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from dns_upstream import Dns, Echo as DnsEcho
sys.path.insert(0, str(ROOT / "tests/stream"))
from interop import CAUCE, TOKEN, ThreadTcp, eventual, free_port, start_process, start_server, tcp

USER = "fixture"
PASSWORD = "test-only-password"
MAILD = {"smtp": 25, "imap": 143, "pop3": 110}
NGINX_MAIL = os.environ.get("NGINX_MAIL")


class Auth(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        protocol = self.headers["Auth-Protocol"]
        self.server.requests.append({
            "protocol": protocol, "ssl": self.headers["Auth-SSL"],
            "method": self.headers["Auth-Method"], "peer": self.headers["Client-IP"],
            "attempt": int(self.headers["Auth-Login-Attempt"]),
        })
        if self.server.mode == "redirect":
            self.send_response(307)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/next")
        else:
            self.send_response(200)
            valid = (unquote(self.headers["Auth-User"]), unquote(self.headers["Auth-Pass"])) == (USER, PASSWORD)
            valid |= self.server.mode == "approve"
            waiting = self.server.mode in ("wait_forever", "wait_long")
            waiting |= self.server.mode == "wait_once" and len(self.server.requests) == 1
            if waiting:
                self.send_header("Auth-Status", "WAIT")
                self.send_header("Auth-Wait", {"wait_once": "1", "wait_long": "30"}.get(self.server.mode, "0"))
            elif valid:
                port = self.server.ports[protocol] if self.server.mode != "outside" else 1
                self.send_header("Auth-Status", "OK")
                if self.server.mode == "duplicate":
                    self.send_header("Auth-Status", "OK")
                self.send_header("Auth-Server", "127.0.0.1")
                self.send_header("Auth-Port", str(port))
                if self.server.mode in ("rewrite", "rewrite_duplicate"):
                    self.send_header("Auth-User", "service-user")
                    self.send_header("Auth-Pass", "service percent% secret")
                    if self.server.mode == "rewrite_duplicate":
                        self.send_header("Auth-Pass", "second value")
            else:
                self.send_header("Auth-Status", "opaque backend text")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


class MailTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="c8-mail-")))
        self.auth = start_server(self.stack, http.server.ThreadingHTTPServer, Auth)
        self.auth.requests, self.auth.mode = [], "reject_bad"
        self.auth.ports = {protocol: free_port() for protocol in MAILD}
        self.ports = {protocol: free_port() for protocol in MAILD}
        self.admin = free_port()
        self.cert = self.tmp / "cert.pem"
        self.key = self.tmp / "key.pem"
        req = self.tmp / "req.conf"
        req.write_text("""[req]
distinguished_name=dn
x509_extensions=ext
prompt=no
[dn]
CN=localhost
[ext]
subjectAltName=DNS:localhost,IP:127.0.0.1
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
""")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-config", str(req), "-keyout", str(self.key), "-out", str(self.cert)],
                       check=True, capture_output=True)
        self.tls = ssl.create_default_context(cafile=str(self.cert))

    def configuration(self, mode="starttls", **options):
        config = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
        for entry in ("listen", "routes", "upstreams"):
            config.pop(entry)
        config["logs"]["enabled"] = False
        config["admin"] = f"127.0.0.1:{self.admin}"
        config["mail"] = [
            {"listen": f"127.0.0.1:{port}", "protocol": proto, "tls_mode": mode,
             "tls": {"cert_file": str(self.cert), "key_file": str(self.key)},
             "auth_http": f"http://127.0.0.1:{self.auth.server_port}/auth",
             "auth_mechanisms": {"smtp": ["plain", "login"], "imap": ["login", "plain"],
                                 "pop3": ["user_pass"]}[proto],
             "backends": [{"address": f"127.0.0.1:{self.auth.ports[proto]}"}], **options}
            for proto, port in self.ports.items()
        ]
        return {"version": 1, "proxy": config}

    def start(self, mode="starttls", configuration=None, config_file="cauce", **options):
        self.config = self.tmp / f"{config_file}.yaml"
        self.log = self.tmp / f"{config_file}.log"
        self.config.write_text(json.dumps(configuration or self.configuration(mode, **options)))
        proc = start_process(self.stack, [CAUCE, str(self.config)], self.log,
                             env={**os.environ, "CAUCE_ADMIN_TOKEN": TOKEN})
        try:
            eventual(lambda: '"event":"started"' in self.log.read_text())
        except AssertionError:
            self.fail(self.log.read_text())
        return proc

    def origin(self):
        command = ["docker", "run", "--rm", "-d", "--pull=never"]
        for proto, port in MAILD.items():
            command += ["-p", f"127.0.0.1:{self.auth.ports[proto]}:{port}"]
        container = subprocess.check_output(command + ["cauce-m8-mail"], text=True).strip()
        self.stack.callback(subprocess.run, ["docker", "stop", "-t", "1", container], stdout=subprocess.DEVNULL)
        for port in self.auth.ports.values():
            def ready():
                with tcp(port) as stream:
                    return bool(stream.recv(256))
            try:
                eventual(ready, seconds=20)
            except AssertionError:
                self.fail(subprocess.check_output(["docker", "logs", container], stderr=subprocess.STDOUT, text=True))
        versions = subprocess.check_output(["docker", "exec", container, "sh", "-c",
                                            "dovecot --version; postconf -h mail_version"], text=True)
        print("backend versions", versions.strip().replace("\n", " / "), flush=True)

    def reference(self, smtp_name=None):
        version = subprocess.run([NGINX_MAIL, "-V"], capture_output=True, text=True, check=True).stderr
        self.assertIn("nginx/1.30.8\n", version)
        self.assertIn("--with-mail_ssl_module", version)
        ports = {proto: free_port() for proto in MAILD}
        config = self.tmp / "nginx.conf"
        servers = []
        for proto, port in ports.items():
            options = {"smtp": "smtp_auth plain login; proxy_smtp_auth on;",
                       "imap": "imap_auth plain login;", "pop3": "pop3_auth plain;"}[proto]
            if proto == "smtp" and smtp_name:
                options += f" server_name {smtp_name};"
            servers.append(f"server {{ listen 127.0.0.1:{port}; protocol {proto}; {options} }}")
        config.write_text(f"""
daemon off;
master_process off;
error_log stderr notice;
pid {self.tmp}/nginx.pid;
events {{ worker_connections 128; }}
mail {{
    server_name localhost;
    auth_http http://127.0.0.1:{self.auth.server_port}/auth;
    starttls only;
    ssl_certificate {self.cert};
    ssl_certificate_key {self.key};
    xclient off;
    {" ".join(servers)}
}}
""")
        log = config.with_suffix(".log")
        start_process(self.stack, [NGINX_MAIL, "-p", str(self.tmp), "-c", str(config)], log)
        def ready():
            with tcp(ports["smtp"]) as stream:
                return stream.recv(256).startswith(b"220")
        try:
            eventual(ready)
        except AssertionError:
            self.fail(log.read_text())
        return ports

    def smtp(self, port, implicit=False):
        client = (smtplib.SMTP_SSL("127.0.0.1", port, timeout=4, context=self.tls) if implicit
                  else smtplib.SMTP("127.0.0.1", port, timeout=4))
        self.stack.callback(client.close)
        return client

    def exercise(self, ports, implicit=False):
        with self.smtp(ports["smtp"], implicit) as client:
            self.assertEqual(client.ehlo()[0], 250)
            if not implicit:
                self.assertTrue(client.has_extn("starttls"))
                self.assertFalse(client.has_extn("auth"))
                self.assertEqual(client.starttls(context=self.tls)[0], 220)
                self.assertEqual(client.ehlo()[0], 250)
            self.assertIn("PLAIN", client.esmtp_features["auth"].upper())
            self.assertEqual(client.login(USER, PASSWORD)[0], 235)
            self.assertEqual(client.noop()[0], 250)
        client = (imaplib.IMAP4_SSL("127.0.0.1", ports["imap"], ssl_context=self.tls, timeout=4)
                  if implicit else imaplib.IMAP4("127.0.0.1", ports["imap"], timeout=4))
        with client:
            if not implicit:
                self.assertIn("STARTTLS", client.capabilities)
                self.assertEqual(client.starttls(self.tls)[0], "OK")
            self.assertEqual(client.login(USER, PASSWORD)[0], "OK")
            self.assertEqual(client.select("INBOX"), ("OK", [b"0"]))
        client = (poplib.POP3_SSL("127.0.0.1", ports["pop3"], context=self.tls, timeout=4)
                  if implicit else poplib.POP3("127.0.0.1", ports["pop3"], timeout=4))
        try:
            if not implicit:
                self.assertIn("STLS", client.capa())
                self.assertTrue(client.stls(self.tls).startswith(b"+OK"))
            self.assertTrue(client.user(USER).startswith(b"+OK"))
            self.assertTrue(client.pass_(PASSWORD).startswith(b"+OK"))
            self.assertEqual(client.stat(), (0, 0))
            client.quit()
        finally:
            client.close()

    def compare_imap_starttls(self, hostname):
        self.start()
        reference = self.reference()
        self.tls.minimum_version = self.tls.maximum_version = ssl.TLSVersion.TLSv1_3
        for engine, port in (("cauce", self.ports["imap"]), ("nginx", reference["imap"])):
            with self.subTest(engine=engine):
                client = imaplib.IMAP4("127.0.0.1", port, timeout=2)
                # Retain the connected socket and vary only the name verified during STARTTLS.
                client.host = hostname
                try:
                    self.assertEqual(client.state, "NONAUTH")
                    self.assertIn("STARTTLS", client.capabilities)
                    self.assertIn("LOGINDISABLED", client.capabilities)
                    self.assertNotIn("AUTH=PLAIN", client.capabilities)
                    observed = {"engine": engine, "hostname": hostname, "state_before": client.state,
                                "starttls_before": True, "login_disabled_before": True, "auth_plain_before": False}
                    if hostname == "localhost":
                        self.assertEqual(client.starttls(self.tls)[0], "OK")
                        self.assertEqual(client.sock.version(), "TLSv1.3")
                        self.assertEqual(client.state, "NONAUTH")
                        self.assertNotIn("STARTTLS", client.capabilities)
                        self.assertIn("AUTH=PLAIN", client.capabilities)
                        self.assertEqual(client.noop()[0], "OK")
                        observed.update(tls_version="TLSv1.3", state_after=client.state,
                                        starttls_after=False, auth_plain_after=True, noop="OK")
                    else:
                        with self.assertRaises(ssl.SSLCertVerificationError) as rejected:
                            client.starttls(self.tls)
                        self.assertEqual(rejected.exception.verify_code, 62)
                        observed.update(tls_verify_code=62, post_tls_commands=0)
                    self.assertEqual(self.auth.requests, [])
                    print(json.dumps(dict(observed, auth_requests=0)))
                finally:
                    with contextlib.suppress(OSError):
                        client.shutdown()

    @unittest.skipUnless(NGINX_MAIL, "set NGINX_MAIL to the pinned NGINX 1.30.8 executable")
    def test_nginx_imap_starttls_updates_capability_and_keeps_nonauth(self):
        self.compare_imap_starttls("localhost")

    @unittest.skipUnless(NGINX_MAIL, "set NGINX_MAIL to the pinned NGINX 1.30.8 executable")
    def test_nginx_imap_starttls_rejects_wrong_name(self):
        self.compare_imap_starttls("other.fixture.test")

    def test_tls_gate_relay_denial_and_fragmented_transition(self):
        self.start()
        with self.smtp(self.ports["smtp"]) as client:
            self.assertEqual(client.ehlo()[0], 250)
            for command in ("MAIL FROM:<test@fixture.test>", "RCPT TO:<test@fixture.test>", "AUTH PLAIN YQ=="):
                self.assertEqual(client.docmd(command)[0], 530)
            client.starttls(context=self.tls)
            self.assertEqual(client.docmd("AUTH PLAIN YQ==")[0], 503)
            client.ehlo()
            self.assertEqual(client.docmd("DATA")[0], 530)
            self.assertEqual(client.docmd("AUTH PLAIN YQ==")[0], 501)
        self.assertEqual(self.auth.requests, [])
        for proto, request in {"smtp": b"STARTTLS\r\nNOOP\r\n", "imap": b"a STARTTLS\r\nb NOOP\r\n",
                               "pop3": b"STLS\r\nUSER fixture\r\n"}.items():
            with tcp(self.ports[proto]) as stream:
                self.assertTrue(stream.recv(256))
                stream.sendall(request)
                response = stream.recv(256)
                if response:
                    self.assertIn(b"TLS", response)
                    self.assertEqual(stream.recv(256), b"")
        with tcp(self.ports["imap"]) as stream:
            self.assertTrue(stream.recv(256).startswith(b"* OK"))
            for fragment in (b"x STA", b"RTTLS\r", b"\n"):
                stream.sendall(fragment)
            self.assertTrue(stream.recv(256).startswith(b"x OK"))
            with self.tls.wrap_socket(stream, server_hostname="localhost") as encrypted:
                encrypted.sendall(b"A LOGIN fixture {42}\r\n")
                self.assertTrue(encrypted.recv(256).startswith(b"A BAD"))
        self.assertEqual(self.auth.requests, [])

    def test_mail_inheritance_and_tls_capability_announcements(self):
        override = start_server(self.stack, http.server.ThreadingHTTPServer, Auth)
        override.requests, override.mode, override.ports = [], "reject_bad", self.auth.ports
        config = self.configuration()
        settings = config["proxy"]
        defaults = settings["mail"][0]
        settings["mail_defaults"] = {
            "auth_http": defaults["auth_http"], "tls": defaults["tls"], "server_name": "localhost",
        }
        for listener in settings["mail"]:
            del listener["auth_http"], listener["tls"]
            if listener["protocol"] == "smtp":
                listener["server_name"] = "smtp.mail.test"
                listener["auth_http"] = f"http://127.0.0.1:{override.server_port}/auth"
        self.start(configuration=config)
        ports = [self.ports]
        if NGINX_MAIL:
            ports.append(self.reference(smtp_name="smtp.mail.test"))
        auth = base64.b64encode(b"\0fixture\0invalid").decode()
        for listeners in ports:
            with self.smtp(listeners["smtp"]) as client:
                code, response = client.ehlo()
                self.assertEqual(code, 250)
                self.assertTrue(response.startswith(b"smtp.mail.test"))
                self.assertTrue(client.has_extn("starttls"))
                self.assertFalse(client.has_extn("auth"))
                client.starttls(context=self.tls)
                self.assertEqual(client.ehlo()[0], 250)
                self.assertFalse(client.has_extn("starttls"))
                self.assertIn("PLAIN", client.esmtp_features["auth"].split())
                self.assertEqual(client.docmd("AUTH PLAIN " + auth)[0], 535)
        self.assertEqual([request["protocol"] for request in override.requests], ["smtp"])
        with contextlib.closing(poplib.POP3("127.0.0.1", self.ports["pop3"], timeout=4)) as client:
            self.assertIn("STLS", client.capa())
            self.assertNotIn("USER", client.capa())
            client.stls(context=self.tls)
            self.assertIn("USER", client.capa())
            client.user(USER)
            with self.assertRaises(poplib.error_proto):
                client.pass_("invalid")
        expected = ["smtp", "pop3"] if NGINX_MAIL else ["pop3"]
        self.assertEqual([request["protocol"] for request in self.auth.requests], expected)

    def test_auth_http_rejection_failure_allowlist_redaction_and_reload(self):
        proc = self.start("implicit")
        for mode, expected in (("reject_bad", 535), ("duplicate", 454), ("redirect", 454),
                               ("outside", 454), ("approve", 454)):
            with self.subTest(mode=mode), self.smtp(self.ports["smtp"], True) as client:
                self.auth.mode = mode
                client.ehlo()
                password = "confidential % fixture" if mode in ("approve", "reject_bad") else PASSWORD
                auth = base64.b64encode(f"\0{USER}\0{password}".encode()).decode()
                self.assertEqual(client.docmd("AUTH PLAIN " + auth)[0], expected)
        self.assertEqual(len(self.auth.requests), 5)
        self.assertEqual(self.auth.requests[0], {"protocol": "smtp", "ssl": "on", "method": "plain",
                                                 "peer": "127.0.0.1", "attempt": 1})
        config = self.configuration("implicit")
        config["proxy"]["mail"][0]["max_connections"] = 42
        self.config.write_text(json.dumps(config))
        proc.send_signal(signal.SIGHUP)
        eventual(lambda: '"config_version":2' in self.log.read_text())
        self.assertNotIn("confidential", self.log.read_text())
        self.assertNotIn(PASSWORD, self.log.read_text())
        with self.smtp(self.ports["smtp"], True) as client:
            self.assertEqual(client.ehlo()[0], 250)

    def test_auth_http_wait_polls_same_attempt_within_deadline(self):
        class Origin(socketserver.StreamRequestHandler):
            def handle(self):
                self.server.accepted += 1
                self.wfile.write(b"+OK ready\r\n")
                for expected in (b"USER", b"PASS", b"QUIT"):
                    if not self.rfile.readline(2048).startswith(expected):
                        return
                    self.wfile.write(b"+OK accepted\r\n")

        origin = start_server(self.stack, ThreadTcp, Origin, port=self.auth.ports["pop3"])
        origin.accepted = 0
        self.start(auth_timeout_ms=2300)

        def authenticate(port):
            with contextlib.closing(poplib.POP3("127.0.0.1", port, timeout=4)) as client:
                client.stls(context=self.tls)
                client.user(USER)
                result = client.pass_(PASSWORD)
                client.quit()
                return result

        ports = [self.ports["pop3"]]
        if NGINX_MAIL:
            ports.append(self.reference()["pop3"])
        for port in ports:
            self.auth.mode = "wait_once"
            self.auth.requests.clear()
            started = time.monotonic()
            self.assertTrue(authenticate(port).startswith(b"+OK"))
            self.assertGreaterEqual(time.monotonic() - started, 0.9)
            self.assertEqual([request["attempt"] for request in self.auth.requests], [1, 1])
        self.assertEqual(origin.accepted, len(ports))
        for mode, expected in (("wait_forever", 3), ("wait_long", 1)):
            with self.subTest(mode=mode):
                self.auth.mode = mode
                self.auth.requests.clear()
                with self.assertRaises(poplib.error_proto):
                    authenticate(ports[0])
                self.assertEqual([request["attempt"] for request in self.auth.requests], [1] * expected)
                self.assertEqual(origin.accepted, len(ports))

    def test_auth_http_rewrites_backend_credentials(self):
        class Origin(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(b"+OK ready\r\n")
                commands = []
                for expected in (b"USER ", b"PASS "):
                    line = self.rfile.readline(2048)
                    if not line.startswith(expected):
                        return
                    commands.append(line)
                    if expected == b"PASS ":
                        self.server.commands.append(commands)
                    self.wfile.write(b"+OK accepted\r\n")

        origin = start_server(self.stack, ThreadTcp, Origin, port=self.auth.ports["pop3"])
        origin.commands = []
        self.start()
        self.auth.mode = "rewrite"
        ports = [self.ports["pop3"]]
        if NGINX_MAIL:
            ports.append(self.reference()["pop3"])

        def authenticate(port):
            with contextlib.closing(poplib.POP3("127.0.0.1", port, timeout=4)) as client:
                client.stls(context=self.tls)
                client.user(USER)
                return client.pass_(PASSWORD)

        for port in ports:
            self.assertTrue(authenticate(port).startswith(b"+OK"))
        self.assertEqual(origin.commands, [
            [b"USER service-user\r\n", b"PASS service percent% secret\r\n"]
        ] * len(ports))
        self.auth.mode = "rewrite_duplicate"
        with self.assertRaises(poplib.error_proto):
            authenticate(ports[0])
        self.assertEqual(len(origin.commands), len(ports))
        self.assertNotIn("service percent%", self.log.read_text())

    def test_smtp_admission_recovers_after_quit(self):
        configuration = self.configuration(max_connections=1, auth_timeout_ms=10000)
        configuration["proxy"]["mail"] = [configuration["proxy"]["mail"][0]]
        self.assertEqual(configuration["proxy"]["mail"][0]["protocol"], "smtp")
        self.start(configuration=configuration)
        stages = {}

        def observe(phase, active, accepted, rejected):
            names = ("sessions_active", "sessions_accepted_total", "sessions_rejected_total")

            def matches():
                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", self.admin, timeout=1)) as conn:
                    conn.request("GET", "/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
                    response = conn.getresponse()
                    lines = response.read().decode().splitlines()
                    self.assertEqual(response.status, 200)
                observed = {
                    name: int(line.split()[1])
                    for name in names for line in lines if line.startswith(f"cauce_mail_{name} ")
                }
                if observed != dict(zip(names, (active, accepted, rejected))):
                    return False
                stages[phase] = observed
                return True

            eventual(matches)

        port = self.ports["smtp"]
        observe("initial", 0, 0, 0)
        with self.smtp(port) as retained:
            self.assertEqual(retained.ehlo()[0], 250)
            observe("admitted", 1, 1, 0)
            with tcp(port) as denied:
                self.assertEqual(denied.recv(256), b"")
            self.assertEqual(retained.noop()[0], 250)
            observe("rejected", 1, 1, 1)
            self.assertEqual(retained.quit()[0], 221)
        observe("released", 0, 1, 1)
        with self.smtp(port) as fresh:
            self.assertEqual(fresh.ehlo()[0], 250)
            observe("readmitted", 1, 2, 1)
            self.assertEqual(fresh.quit()[0], 221)
        observe("finished", 0, 2, 1)
        self.assertEqual(self.auth.requests, [])
        print(json.dumps({"stages": stages, "max_connections": 1, "rejected_tcp_eof": True,
                          "retained_noop": 250, "readmitted_ehlo": 250, "auth_http_requests": 0,
                          "yaml_sha256": hashlib.sha256(self.config.read_bytes()).hexdigest()}))

    def test_connection_admission_auth_deadline_and_protocol_bounds(self):
        self.start(max_connections=1, auth_timeout_ms=700)
        with tcp(self.ports["pop3"]) as first:
            self.assertTrue(first.recv(256).startswith(b"+OK"))
            with tcp(self.ports["pop3"]) as second:
                self.assertEqual(second.recv(256), b"")
            self.assertEqual(first.recv(256), b"")
        with tcp(self.ports["imap"]) as stream:
            self.assertTrue(stream.recv(256).startswith(b"* OK"))
            stream.sendall(b"x " + b"A" * 2048 + b"\r\n")
            try:
                self.assertEqual(stream.recv(256), b"")
            except ConnectionResetError:
                pass
        self.assertEqual(self.auth.requests, [])

    def test_backend_starttls_precedes_credentials_for_all_protocols(self):
        plain = {
            "smtp": (b"220 ready\r\n", [(b"EHLO ", b"250-ready\r\n250 STARTTLS\r\n"),
                                        (b"STARTTLS\r\n", b"220 Upgrade\r\n")]),
            "imap": (b"* OK ready\r\n", [(b"cauce-tls STARTTLS\r\n", b"cauce-tls OK Upgrade\r\n")]),
            "pop3": (b"+OK ready\r\n", [(b"STLS\r\n", b"+OK Upgrade\r\n")]),
        }
        encrypted = {
            "smtp": [(b"EHLO ", b"250-ready\r\n250 AUTH PLAIN\r\n"),
                     (b"AUTH PLAIN ", b"235 Authenticated\r\n")],
            "imap": [(b'cauce LOGIN "fixture" "test-only-password"\r\n', b"cauce OK logged in\r\n")],
            "pop3": [(b"USER fixture\r\n", b"+OK\r\n"), (b"PASS test-only-password\r\n", b"+OK\r\n")],
        }
        secure = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        secure.load_cert_chain(self.cert, self.key)

        class Origin(socketserver.BaseRequestHandler):
            def handle(self):
                def exchange(sock, script):
                    with sock.makefile("rb") as reader:
                        for expected, reply in script:
                            command = reader.readline(2048)
                            if not command.startswith(expected):
                                return False
                            sock.sendall(reply)
                    return True

                self.request.settimeout(3)
                greeting, commands = plain[self.server.protocol]
                self.request.sendall(greeting)
                if self.server.refuse:
                    with self.request.makefile("rb") as reader:
                        if reader.readline(2048) == b"STLS\r\n":
                            self.request.sendall(b"-ERR upgrade refused\r\n")
                            self.server.after_refusal.append(reader.readline(2048))
                    return
                if exchange(self.request, commands):
                    with secure.wrap_socket(self.request, server_side=True) as upgraded:
                        if exchange(upgraded, encrypted[self.server.protocol]):
                            self.server.authenticated += 1

        origins = {}
        for proto in MAILD:
            origin = start_server(self.stack, ThreadTcp, Origin, port=self.auth.ports[proto])
            origin.protocol, origin.refuse, origin.authenticated = proto, False, 0
            origin.after_refusal = []
            origins[proto] = origin
        config = self.configuration("implicit")
        for listener in config["proxy"]["mail"]:
            listener["backends"][0].update(
                tls_mode="starttls", tls={"server_name": "localhost", "ca_file": str(self.cert)}
            )
        self.start(configuration=config)
        with self.smtp(self.ports["smtp"], True) as client:
            client.ehlo()
            self.assertEqual(client.login(USER, PASSWORD)[0], 235)
        with tcp(self.ports["imap"]) as raw:
            with self.tls.wrap_socket(raw, server_hostname="localhost") as client:
                with client.makefile("rb") as response:
                    self.assertTrue(response.readline().startswith(b"* OK"))
                    client.sendall(f"A LOGIN {USER} {PASSWORD}\r\n".encode())
                    self.assertTrue(response.readline().startswith(b"A OK"))

        def pop_login():
            with contextlib.closing(poplib.POP3_SSL(
                    "127.0.0.1", self.ports["pop3"], context=self.tls, timeout=4)) as client:
                client.user(USER)
                return client.pass_(PASSWORD)

        self.assertTrue(pop_login().startswith(b"+OK"))
        eventual(lambda: all(origin.authenticated == 1 for origin in origins.values()))
        origins["pop3"].refuse = True
        with self.assertRaises(poplib.error_proto):
            pop_login()
        eventual(lambda: origins["pop3"].after_refusal)
        self.assertEqual(origins["pop3"].after_refusal, [b""])

    def test_backend_tls_precedes_credential_transmission(self):
        class Origin(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(b"+OK encrypted backend\r\n")
                for expected in (f"USER {USER}", f"PASS {PASSWORD}", "STAT"):
                    actual = self.rfile.readline(2048)
                    self.server.commands.append(actual)
                    if actual != (expected + "\r\n").encode():
                        return
                    self.wfile.write(b"+OK 0 0\r\n")

        origin = start_server(self.stack, ThreadTcp, Origin)
        origin.commands = []
        secure = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        secure.load_cert_chain(self.cert, self.key)
        origin.socket = secure.wrap_socket(origin.socket, server_side=True)
        port = origin.server_address[1]
        self.auth.ports["pop3"] = port
        config = self.configuration("implicit")
        config["proxy"]["mail"][2]["backends"][0]["tls"] = {
            "server_name": "localhost", "ca_file": str(self.cert)}
        dns = start_server(self.stack, socketserver.UDPServer, Dns)
        dns.family = socket.AF_INET
        config["proxy"]["dns"] = {"servers": [f"127.0.0.1:{dns.server_address[1]}"]}
        config["proxy"]["mail"][2]["backends"][0]["dns_address"] = f"origin.test:{port}"
        # Validate and launch exactly the edited configuration.
        self.start(configuration=config)
        client = poplib.POP3_SSL("127.0.0.1", self.ports["pop3"], context=self.tls, timeout=4)
        self.stack.callback(client.close)
        client.user(USER)
        client.pass_(PASSWORD)
        self.assertEqual(client.stat(), (0, 0))
        self.assertEqual(len(origin.commands), 3)

        bad_config = self.configuration("implicit")
        bad_config["proxy"]["admin"] = f"127.0.0.1:{free_port()}"
        bad_listeners = self.ports.copy()
        for settings in bad_config["proxy"]["mail"]:
            bad_listeners[settings["protocol"]] = free_port()
            settings["listen"] = f"127.0.0.1:{bad_listeners[settings['protocol']]}"
        bad_config["proxy"]["mail"][2]["backends"][0]["tls"] = {
            "server_name": "unexpected.test", "ca_file": str(self.cert)}
        self.start(configuration=bad_config, config_file="bad-backend-name")
        client = poplib.POP3_SSL("127.0.0.1", bad_listeners["pop3"], context=self.tls, timeout=4)
        self.stack.callback(client.close)
        client.user(USER)
        with self.assertRaises(poplib.error_proto) as result:
            client.pass_(PASSWORD)
        self.assertIn(b"SYS/TEMP", result.exception.args[0])
        self.assertEqual(len(origin.commands), 3)

    def test_stream_probes_recover_same_socket_with_retained_session(self):
        class Witness(DnsEcho):
            def handle(self):
                self.request.settimeout(4)
                first = self.request.recv(1)
                if not first:
                    self.server.probes.append(self.client_address)
                    return
                self.request.sendall(self.server.marker)
                super().handle()

        def origin(stack, marker, port=0):
            server = start_server(stack, ThreadTcp, Witness, port=port)
            server.marker, server.probes = marker, []
            return server

        with contextlib.ExitStack() as initial:
            primary = origin(initial, b"P")
            endpoint = primary.server_address
            backup = origin(self.stack, b"B")
            listener = free_port()
            config = self.configuration()
            proxy = config["proxy"]
            del proxy["mail"]
            proxy["stream"] = {
                "upstreams": [{
                    "id": "target",
                    "active_health": {"interval_ms": 150, "timeout_ms": 100, "failures": 1, "successes": 2},
                    "endpoints": [
                        {"address": f"127.0.0.1:{endpoint[1]}"},
                        {"address": f"127.0.0.1:{backup.server_address[1]}", "backup": True},
                    ],
                }],
                "tcp": [{"listen": f"127.0.0.1:{listener}", "upstream": "target",
                         "options": {"connect_attempts": 1}}],
            }
            proc = self.start(configuration=config)
            eventual(lambda: len(primary.probes) >= 2)

            def exchange(client, expected):
                client.sendall(b"x")
                self.assertEqual(client.recv(1), expected)

            with tcp(listener) as retained:
                exchange(retained, b"P")
                initial.close()
                with self.assertRaises(ConnectionRefusedError):
                    socket.create_connection(endpoint, timeout=1).close()
                seen = len(backup.probes)
                eventual(lambda: len(backup.probes) >= seen + 4)
                with tcp(listener) as fallback:
                    exchange(fallback, b"B")
                exchange(retained, b"P")

                recovered = origin(self.stack, b"R", port=endpoint[1])
                self.assertEqual(recovered.server_address, endpoint)
                eventual(lambda: len(recovered.probes) >= 3)
                with tcp(listener) as fresh:
                    exchange(fresh, b"R")
                exchange(retained, b"P")

        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", self.admin, timeout=1)) as conn:
            conn.request("GET", "/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            metrics = response.read().decode().splitlines()
            self.assertIn("cauce_tcp_upstream_failures_total 0", metrics)
        proc.terminate()
        self.assertEqual(proc.wait(timeout=6), 0)
        self.assertEqual(self.auth.requests, [])
        print(json.dumps({"primary_endpoint": endpoint, "direct_connection_refused": True,
                          "backup_probes_while_primary_closed": 4, "recovered_probe_eofs": len(recovered.probes),
                          "retained_echo": ["P", "P", "P"], "new_echo": ["B", "R"],
                          "stream_client_connections": 3, "passive_upstream_failures": 0,
                          "yaml_sha256": hashlib.sha256(self.config.read_bytes()).hexdigest(), "exit_status": 0}))

    def test_stream_and_mail_probes_recover_from_shared_dns_failure(self):
        class RecordingDns(Dns):
            def handle(self):
                query, _ = self.request
                end, labels = 12, []
                while length := query[end]:
                    labels.append(query[end + 1:end + length + 1].decode())
                    end += length + 1
                name = ".".join(labels)
                if query[end + 1:end + 3] != b"\x00\x01":
                    return super().handle()
                with self.server.phase_lock:
                    phase = "answer" if self.server.family == socket.AF_INET else "no-address"
                    super().handle()
                    self.server.observed[name, phase] += 1

        class StreamOrigin(DnsEcho):
            def handle(self):
                self.server.connections.append(self.client_address)
                super().handle()

        class MailOrigin(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(1)
                self.request.sendall(b"220 fixture.test ESMTP\r\n")
                self.server.probe_bytes.append(self.request.recv(256))

        dns = start_server(self.stack, socketserver.UDPServer, RecordingDns)
        dns.family, dns.observed = None, Counter()
        dns.phase_lock = threading.Lock()
        primary = start_server(self.stack, ThreadTcp, StreamOrigin)
        primary.marker, primary.connections = b"P", []
        backup = start_server(self.stack, ThreadTcp, DnsEcho)
        backup.marker = b"B"
        mail = start_server(self.stack, ThreadTcp, MailOrigin)
        mail.probe_bytes = []
        backend_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        backend_tls.load_cert_chain(self.cert, self.key)
        mail.socket = backend_tls.wrap_socket(mail.socket, server_side=True)
        self.auth.ports["smtp"] = mail.server_address[1]
        listener = free_port()
        config = self.configuration("implicit")
        proxy = config["proxy"]
        proxy["dns"] = {"servers": [f"127.0.0.1:{dns.server_address[1]}"],
                        "timeout_ms": 100, "failure_cooldown_ms": 100}
        health = {"interval_ms": 150, "timeout_ms": 100, "failures": 2, "successes": 2}
        smtp = next(value for value in proxy["mail"] if value["protocol"] == "smtp")
        proxy["mail"] = [smtp]
        smtp["backends"][0].update(dns_address=f"mail-recover.test:{mail.server_address[1]}",
                                   active_health=health,
                                   tls={"server_name": "localhost", "ca_file": str(self.cert)})
        proxy["stream"] = {
            "upstreams": [{
                "id": "target", "active_health": health,
                "endpoints": [
                    {"dns_address": f"stream-recover.test:{primary.server_address[1]}"},
                    {"address": f"127.0.0.1:{backup.server_address[1]}", "backup": True},
                ],
            }],
            "tcp": [{"listen": f"127.0.0.1:{listener}", "upstream": "target"}],
        }
        proc = self.start(configuration=config)
        names = {"mail-recover.test", "stream-recover.test"}
        eventual(lambda: all(dns.observed[name, "no-address"] >= 3 for name in names))
        self.assertEqual(primary.connections, [])
        self.assertEqual(mail.probe_bytes, [])

        def exchange(client, expected):
            client.sendall(b"x")
            self.assertEqual(client.recv(1), expected)

        with tcp(listener) as retained:
            exchange(retained, b"B")
            with dns.phase_lock:
                dns.family = socket.AF_INET
            eventual(lambda: all((name, "answer") in dns.observed for name in names))
            # The third TCP handshake follows the two successful health checks
            # required to make the primary eligible. No client retry is needed.
            eventual(lambda: len(primary.connections) >= 3 and len(mail.probe_bytes) >= 2)
            with tcp(listener) as fresh:
                exchange(fresh, b"P")
            exchange(retained, b"B")
            with contextlib.closing(smtplib.SMTP_SSL(
                    "127.0.0.1", self.ports["smtp"], context=self.tls, timeout=3)) as client:
                self.assertEqual(client.ehlo("fixture.test")[0], 250)

        proc.terminate()
        self.assertEqual(proc.wait(timeout=6), 0)
        self.assertTrue(all(data == b"" for data in mail.probe_bytes))
        self.assertEqual(self.auth.requests, [])
        if os.environ.get("CAUCE_DNS_RECOVERY_RECEIPT") == "1":
            print(json.dumps({
                "dns_observed": sorted(dns.observed), "mail_probe_eofs": len(mail.probe_bytes),
                "mail_probe_bytes_received": sum(map(len, mail.probe_bytes)), "auth_requests": 0,
                "smtp_pre_auth_ehlo": 250, "stream_client_connections": 2,
                "stream_echo": {"retained_before": "B", "fresh_after": "P", "retained_after": "B"},
                "yaml_sha256": hashlib.sha256(self.config.read_bytes()).hexdigest(), "exit_status": 0,
            }))

    def test_dns_rotation_preserves_authenticated_pop3_session(self):
        class Origin(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(b"+OK fixture\r\n")
                for credential in (f"USER {USER}", f"PASS {PASSWORD}"):
                    if self.rfile.readline(2048) != (credential + "\r\n").encode():
                        return
                    self.wfile.write(b"+OK accepted\r\n")
                while command := self.rfile.readline(2048):
                    if command == b"STAT\r\n":
                        self.wfile.write(f"+OK {self.server.marker} 0\r\n".encode())
                    else:
                        return

        class ThreadTcp6(ThreadTcp):
            address_family = socket.AF_INET6

            def server_bind(self):
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                super().server_bind()

        ipv4 = start_server(self.stack, ThreadTcp, Origin)
        backend_port = ipv4.server_address[1]
        ipv6 = start_server(self.stack, ThreadTcp6, Origin, host="::1", port=backend_port)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.cert, self.key)
        for origin, marker in [(ipv4, 4), (ipv6, 6)]:
            origin.marker = marker
            origin.socket = tls.wrap_socket(origin.socket, server_side=True)
        self.auth.ports["pop3"] = backend_port
        dns = start_server(self.stack, socketserver.UDPServer, Dns)
        dns.family = socket.AF_INET
        config = self.configuration("implicit")
        config["proxy"]["dns"] = {"servers": [f"127.0.0.1:{dns.server_address[1]}"]}
        backend = config["proxy"]["mail"][2]["backends"][0]
        backend["dns_address"] = f"origin.test:{backend_port}"
        backend["tls"] = {"server_name": "localhost", "ca_file": str(self.cert)}
        self.start(configuration=config)

        def authenticate():
            client = poplib.POP3_SSL("127.0.0.1", self.ports["pop3"], context=self.tls, timeout=4)
            self.stack.callback(client.close)
            client.user(USER)
            client.pass_(PASSWORD)
            return client

        existing = authenticate()
        self.assertEqual(existing.stat(), (4, 0))
        dns.family = socket.AF_INET6
        time.sleep(1.15)
        self.assertEqual(authenticate().stat(), (6, 0))
        self.assertEqual(existing.stat(), (4, 0))

    def test_smtp_probe_greeting_changes_on_same_tls_origin(self):
        healthy = threading.Event()
        observations = []

        class Greeting(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(1)
                code = 220 if healthy.is_set() else 421
                self.request.sendall(f"{code} origin.fixture.test\r\n".encode())
                received = self.request.recv(256)
                observations.append((code, received, self.request.version()))

        origin = start_server(self.stack, ThreadTcp, Greeting)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.cert, self.key)
        origin.socket = tls.wrap_socket(origin.socket, server_side=True)
        self.auth.ports["smtp"] = origin.server_address[1]
        config = self.configuration("implicit")
        smtp = next(item for item in config["proxy"]["mail"] if item["protocol"] == "smtp")
        config["proxy"]["mail"] = [smtp]
        smtp["backends"][0].update(
            tls={"server_name": "localhost", "ca_file": str(self.cert)},
            active_health={"interval_ms": 300, "timeout_ms": 150, "failures": 2, "successes": 2},
        )
        proc = self.start(configuration=config)
        eventual(lambda: sum(code == 421 for code, _, _ in observations) >= 2)
        healthy.set()
        eventual(lambda: sum(code == 220 for code, _, _ in observations) >= 2)
        proc.terminate()
        self.assertEqual(proc.wait(timeout=6), 0)
        self.assertTrue(all(data == b"" and version for _, data, version in observations))
        self.assertEqual(self.auth.requests, [])
        print(json.dumps({
            "endpoint": origin.server_address, "configured_tls_server_name": "localhost",
            "tls_ca_sha256": hashlib.sha256(self.cert.read_bytes()).hexdigest(),
            "greeting_codes": [code for code, _, _ in observations],
            "tls_versions": sorted({version for _, _, version in observations}),
            "probe_application_bytes": sum(len(data) for _, data, _ in observations),
            "auth_http_requests": 0, "smtp_clients": 0, "eligibility_observed": False,
            "yaml_sha256": hashlib.sha256(self.config.read_bytes()).hexdigest(), "exit_status": 0,
        }))

    def test_mail_active_health_greeting_recovery_and_disabled_reload(self):
        class Origin(socketserver.StreamRequestHandler):
            def handle(self):
                if not self.server.healthy:
                    self.server.bad_greetings += 1
                    self.wfile.write(b"-ERR unavailable\r\n")
                    return
                self.server.good_greetings += 1
                self.wfile.write(b"+OK ready\r\n")
                for expected in (b"USER ", b"PASS "):
                    if not self.rfile.readline(2048).startswith(expected):
                        return
                    if expected == b"PASS ":
                        self.server.authenticated += 1
                    self.wfile.write(b"+OK accepted\r\n")

        origin = start_server(self.stack, ThreadTcp, Origin, port=self.auth.ports["pop3"])
        origin.healthy = False
        origin.bad_greetings = origin.good_greetings = origin.authenticated = 0
        config = self.configuration("implicit")
        pop = next(listener for listener in config["proxy"]["mail"] if listener["protocol"] == "pop3")
        pop["backends"][0]["active_health"] = {
            "interval_ms": "300ms", "timeout_ms": "150ms", "failures": 2, "successes": 2,
        }
        proc = self.start(configuration=config)

        def authenticate():
            with contextlib.closing(poplib.POP3_SSL(
                    "127.0.0.1", self.ports["pop3"], context=self.tls, timeout=3)) as client:
                client.user(USER)
                return client.pass_(PASSWORD)

        eventual(lambda: origin.bad_greetings >= 3)
        with self.assertRaises(poplib.error_proto):
            authenticate()
        self.assertEqual(origin.bad_greetings, 3)
        origin.healthy = True
        eventual(lambda: origin.good_greetings >= 3)
        self.assertTrue(authenticate().startswith(b"+OK"))
        self.assertEqual(origin.authenticated, 1)

        del pop["backends"][0]["active_health"]
        self.config.write_text(json.dumps(config))
        proc.send_signal(signal.SIGHUP)
        eventual(lambda: '"config_version":2' in self.log.read_text())
        time.sleep(0.2)
        greetings = origin.good_greetings
        time.sleep(0.5)
        self.assertEqual(origin.good_greetings, greetings)
        self.assertTrue(authenticate().startswith(b"+OK"))

    def test_backend_connection_breaker_recovers_without_replaying_credentials(self):
        class Origin(socketserver.StreamRequestHandler):
            def handle(self):
                self.server.accepted += 1
                self.wfile.write(b"+OK ready\r\n")
                for expected in (b"USER", b"PASS", b"QUIT"):
                    if not self.rfile.readline(2048).startswith(expected):
                        return
                    self.wfile.write(b"+OK 0 0\r\n")

        config = self.configuration("implicit")
        listener = next(item for item in config["proxy"]["mail"] if item["protocol"] == "pop3")
        listener["backends"][0]["connect_resilience"] = {
            "failures": 1, "backoff_ms": "1200ms", "max_backoff_ms": "2400ms",
        }
        self.start(configuration=config)

        def authenticate():
            with contextlib.closing(poplib.POP3_SSL(
                    "127.0.0.1", self.ports["pop3"], context=self.tls, timeout=3)) as client:
                client.user(USER)
                return client.pass_(PASSWORD)

        with self.assertRaises(poplib.error_proto):
            authenticate()
        origin = start_server(self.stack, ThreadTcp, Origin, port=self.auth.ports["pop3"])
        origin.accepted = 0
        with self.assertRaises(poplib.error_proto):
            authenticate()
        self.assertEqual(origin.accepted, 0)
        time.sleep(1.25)
        self.assertTrue(authenticate().startswith(b"+OK"))
        self.assertEqual(origin.accepted, 1)

    def test_reload_adds_and_removes_listeners_with_authenticated_pop3(self):
        class Origin(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(b"+OK greeting\r\n")
                for expected in (b"USER", b"PASS", b"STAT", b"QUIT"):
                    command = self.rfile.readline(2048)
                    if not command.startswith(expected):
                        return
                    self.wfile.write(b"+OK 0 0\r\n")

        origin = start_server(self.stack, ThreadTcp, Origin)
        self.auth.ports["pop3"] = origin.server_address[1]
        config = self.configuration("implicit")
        original = config["proxy"]["mail"]
        added_port = free_port()
        extra = dict(original[0], listen=f"127.0.0.1:{added_port}")
        proc = self.start(configuration=config)
        client = poplib.POP3_SSL("127.0.0.1", self.ports["pop3"], context=self.tls, timeout=4)
        self.stack.callback(client.close)
        client.user(USER)
        client.pass_(PASSWORD)

        config["proxy"]["mail"] = [item for item in original if item["protocol"] != "pop3"] + [extra]
        replacement = self.config.with_suffix(".tmp")
        replacement.write_text(json.dumps(config))
        replacement.replace(self.config)
        proc.send_signal(signal.SIGHUP)
        eventual(lambda: '"config_version":2' in self.log.read_text())
        with self.smtp(added_port, True) as added:
            self.assertEqual(added.ehlo()[0], 250)
        def retired():
            try:
                with tcp(self.ports["pop3"]):
                    return False
            except ConnectionError:
                return True
        eventual(retired)
        self.assertEqual(client.stat(), (0, 0))
        self.assertTrue(client.quit().startswith(b"+OK"))

    def test_retained_mail_rotation_rollback_and_active_session(self):
        class Origin(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(b"+OK greeting\r\n")
                for expected in (b"USER", b"PASS", b"STAT", b"STAT", b"QUIT"):
                    if not self.rfile.readline(2048).startswith(expected):
                        return
                    self.wfile.write(b"+OK 5 10\r\n")

        origin = start_server(self.stack, ThreadTcp, Origin)
        self.auth.ports["pop3"] = origin.server_address[1]
        config = self.configuration("implicit")
        proc = self.start(configuration=config)
        with contextlib.closing(poplib.POP3_SSL(
                "127.0.0.1", self.ports["pop3"], context=self.tls, timeout=4)) as retained:
            retained.user(USER)
            retained.pass_(PASSWORD)
            port = self.ports["smtp"]
            key = self.tmp / "next-key.pem"
            cert = self.tmp / "next.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                            "-config", str(self.tmp / "req.conf"), "-keyout", str(key), "-out", str(cert)],
                           check=True, capture_output=True)
            old_pem, next_pem = self.cert.read_text(), cert.read_text()
            old = ssl.PEM_cert_to_DER_cert(old_pem)
            next_cert = ssl.PEM_cert_to_DER_cert(next_pem)
            self.assertNotEqual(old, next_cert)
            phases = []

            def listener():
                table = Path("/proc/net/tcp")
                if not sys.platform.startswith("linux") or not table.is_file():
                    return None
                inode, = [fields[9] for line in table.read_text().splitlines()[1:]
                          if (fields := line.split())[1] == f"0100007F:{port:04X}" and fields[3] == "0A"]
                for fd in Path(f"/proc/{proc.pid}/fd").iterdir():
                    try:
                        if os.readlink(fd) == f"socket:[{inode}]":
                            return inode
                    except FileNotFoundError:
                        continue
                self.fail("SMTP listener is not owned by the fixture process")

            def probe(smtp, phase, expected, inode, generation):
                self.assertEqual(listener(), inode)
                self.assertEqual(smtp.sock.getpeercert(binary_form=True), old)
                code, _ = smtp.ehlo("fixture.test")
                self.assertEqual(code, 250)
                trust = ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(expected))
                with tcp(port) as raw, trust.wrap_socket(raw, server_hostname="localhost") as encrypted:
                    fresh = encrypted.getpeercert(binary_form=True)
                    self.assertEqual(fresh, expected)
                phases.append({"phase": phase, "generation": generation, "smtp_listener_inode": inode,
                               "retained_certificate_sha256": hashlib.sha256(old).hexdigest(),
                               "fresh_certificate_sha256": hashlib.sha256(fresh).hexdigest(),
                               "retained_smtp_ehlo": code})

            with contextlib.closing(smtplib.SMTP_SSL(
                    "127.0.0.1", port, context=self.tls, timeout=4)) as smtp:
                inode = listener()
                probe(smtp, "initial", old, inode, 1)
                update = self.cert.with_suffix(".tmp")
                update.write_bytes(cert.read_bytes())
                update.replace(self.cert)  # The certificate does not match the still-active key.
                proc.send_signal(signal.SIGHUP)
                eventual(lambda: '"reload_rejected"' in self.log.read_text())
                self.assertNotIn('"event":"reloaded"', self.log.read_text())
                probe(smtp, "rejected", old, inode, 1)
                self.assertEqual(retained.stat(), (5, 10))

                key.replace(self.key)
                proc.send_signal(signal.SIGHUP)
                eventual(lambda: '"event":"reloaded","config_version":2' in self.log.read_text())
                probe(smtp, "promoted", next_cert, inode, 2)
                self.assertEqual(retained.stat(), (5, 10))
            self.assertEqual([event["protocol"] for event in self.auth.requests], ["pop3"])
            if os.environ.get("CAUCE_MAIL_ROTATION_RECEIPT") == "1":
                print(json.dumps({"phases": phases, "synthetic_auth_requests": 1,
                                  "smtp_auth_requests": 0, "authenticated_pop3_stat": [5, 10]}))

    def test_sigterm_drains_authenticated_sessions(self):
        class Origin(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(b"+OK greeting\r\n")
                for expected in (b"USER", b"PASS", b"STAT", b"QUIT"):
                    command = self.rfile.readline(2048)
                    if not command.startswith(expected):
                        return
                    self.wfile.write(b"+OK 0 0\r\n")

        origin = start_server(self.stack, ThreadTcp, Origin)
        self.auth.ports["pop3"] = origin.server_address[1]
        proc = self.start()
        client = poplib.POP3("127.0.0.1", self.ports["pop3"], timeout=4)
        self.stack.callback(client.close)
        client.stls(self.tls)
        client.user(USER)
        client.pass_(PASSWORD)
        proc.send_signal(signal.SIGTERM)

        def listener_closed():
            try:
                with tcp(self.ports["pop3"]):
                    return False
            except (ConnectionRefusedError, ConnectionResetError):
                return True

        eventual(listener_closed)
        self.assertEqual(client.stat(), (0, 0))
        self.assertTrue(client.quit().startswith(b"+OK"))
        self.assertEqual(proc.wait(5), 0)

    @unittest.skipUnless(os.environ.get("CAUCE_MAIL_FIXTURE"), "build tests/mail/Dockerfile and set CAUCE_MAIL_FIXTURE=1")
    def test_postfix_dovecot_and_optional_nginx(self):
        self.origin()
        self.start()
        self.exercise(self.ports)
        if NGINX_MAIL:
            self.exercise(self.reference())
        print(f"SMTP, IMAP and POP3 STARTTLS with Postfix/Dovecot, NGINX differential {bool(NGINX_MAIL)}", flush=True)
        self.assertEqual(len(self.auth.requests), 6 if NGINX_MAIL else 3)

    @unittest.skipUnless(os.environ.get("CAUCE_MAIL_FIXTURE"), "build tests/mail/Dockerfile and set CAUCE_MAIL_FIXTURE=1")
    def test_implicit_tls_to_real_origins(self):
        self.origin()
        self.start("implicit")
        self.exercise(self.ports, implicit=True)
        with self.smtp(self.ports["smtp"], True) as client:
            client.ehlo()
            client.user, client.password = USER, PASSWORD
            self.assertEqual(client.auth("LOGIN", client.auth_login)[0], 235)
        client = imaplib.IMAP4_SSL("127.0.0.1", self.ports["imap"], ssl_context=self.tls, timeout=4)
        with client:
            self.assertEqual(client.authenticate("PLAIN", lambda _: f"\0{USER}\0{PASSWORD}".encode())[0], "OK")
        with self.smtp(self.ports["smtp"], True) as client:
            client.ehlo()
            self.auth.mode = "approve"
            client.user, client.password = USER, "wrong-by-design"
            with self.assertRaises(smtplib.SMTPAuthenticationError) as result:
                client.auth("PLAIN", client.auth_plain)
            self.assertEqual(result.exception.smtp_code, 454)


if __name__ == "__main__":
    unittest.main(verbosity=2)
