import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml
from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts/nginx-migration-report.py"
BINARY = Path(os.environ.get("CAUCE_TEST_BINARY", ROOT / "target/debug/cauce")).resolve()


class MigrationTests(unittest.TestCase):
    def test_proxy_read_timeout_blocks_preview_at_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = (Path(tmp) / name for name in ("nginx.conf", "preview.yaml"))
            for declaration in (
                "proxy_read_timeout 800ms; server { listen 127.0.0.1:8080; server_name app.test; location / { proxy_pass http://127.0.0.1:9000; } }",
                "server { listen 127.0.0.1:8080; server_name app.test; proxy_read_timeout 800ms; location / { proxy_pass http://127.0.0.1:9000; } }",
                "server { listen 127.0.0.1:8080; server_name app.test; location / { proxy_read_timeout 800ms; proxy_pass http://127.0.0.1:9000; } }",
            ):
                source.write_text("events {}\nhttp {\n" + declaration + "\n}\n")
                result = subprocess.run([sys.executable, "-IB", str(TOOL), str(source), "--preview", str(destination)],
                                        capture_output=True, text=True, timeout=20)
                preview = json.loads(result.stdout)["preview"]
                self.assertEqual(result.returncode, 1, preview)
                self.assertFalse(destination.exists())
                self.assertEqual((preview["source"], preview["line"], preview["directive"]),
                                 ("nginx.conf", 3, "proxy_read_timeout"))
                self.assertIn("absolute response-header deadline", preview["diagnostic"])

    def test_cache_preview_reports_storage_admission_key_and_ttl_without_yaml(self):
        source = ROOT / "tests/fixtures/nginx-migration/public-cache-preview.conf"
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "preview.yaml"
            result = subprocess.run([sys.executable, "-IB", str(TOOL), str(source),
                                     "--preview", str(destination)],
                                    capture_output=True, text=True, timeout=20)
            preview = json.loads(result.stdout)["preview"]
            self.assertEqual(result.returncode, 1, preview)
            self.assertFalse(destination.exists())
            self.assertEqual(preview["status"], "unavailable")
            self.assertEqual(
                [(row["directive"], row["source"], row["line"]) for row in preview["blockers"]],
                [(directive, "public-cache-preview.conf", line) for directive, line in (
                    ("proxy_cache_path", 3), ("proxy_cache", 8),
                    ("proxy_cache_key", 9), ("proxy_cache_valid", 10),
                )],
            )
            for blocker, detail in zip(preview["blockers"], ("storage", "invalidation", "cache key", "freshness cap")):
                self.assertIn(detail, blocker["diagnostic"])
            self.assertNotIn("/fixture/nginx-cache", result.stdout)

    def test_application_preview_rejects_entire_mixed_configuration(self):
        sample = (ROOT / "tests/fixtures/nginx-migration/application-preview.conf").read_text()
        modified = sample.replace("memcached_pass 127.0.0.1:9004;", "deny all;\n            memcached_pass 127.0.0.1:9004;")
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = (Path(tmp) / name for name in ("nginx.conf", "preview.yaml"))
            source.write_text(modified)
            result = subprocess.run([sys.executable, "-IB", str(TOOL), str(source), "--preview", str(destination)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertFalse(destination.exists())
            preview = json.loads(result.stdout)["preview"]
            deny_line = next(i for i, line in enumerate(modified.splitlines(), 1) if "deny all;" in line)
            self.assertEqual((preview["source"], preview["line"]), ("nginx.conf", deny_line))
            self.assertIn("unsupported directive", preview["diagnostic"])

    def test_memcached_preview_rejects_unsupported_input(self):
        sample = (ROOT / "tests/fixtures/nginx-migration/memcached-preview.conf").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = (Path(tmp) / name for name in ("nginx.conf", "preview.yaml"))
            for old, new, diagnostic in (
                ("fixture-hit", "$uri", "literal ASCII"),
                ("fixture-hit", "fixture%20hit", "literal ASCII"),
                ("127.0.0.1:9000", "$backend", "literal 127.0.0.1:port"),
                ("set $memcached_key fixture-hit", "deny all", "unsupported directive"),
                ("set $memcached_key fixture-hit", "memcached_gzip_flag 4", "unsupported directive"),
            ):
                with self.subTest(diagnostic=diagnostic):
                    source.write_text(sample.replace(old, new))
                    result = subprocess.run([sys.executable, "-IB", str(TOOL), str(source),
                                             "--preview", str(destination)],
                                            capture_output=True, text=True, timeout=20)
                    preview = json.loads(result.stdout)["preview"]
                    self.assertEqual(result.returncode, 1, preview)
                    self.assertFalse(destination.exists())
                    line = next(i for i, text in enumerate(sample.splitlines(), 1) if old in text)
                    self.assertEqual((preview["source"], preview["line"]), ("nginx.conf", line))
                    self.assertIn(diagnostic, preview["diagnostic"])

    def test_uwsgi_preview_rejects_unsupported_input(self):
        sample = (ROOT / "tests/fixtures/nginx-migration/uwsgi-preview.conf").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = (Path(tmp) / name for name in ("nginx.conf", "preview.yaml"))
            for old, new, diagnostic in (
                ("127.0.0.1:9000", "$backend", "literal 127.0.0.1:port"),
                ("SCRIPT_NAME /app", "SCRIPT_NAME $uri", "literal absolute URI path"),
                ("uwsgi_modifier1 7", "uwsgi_modifier1 256", "literal integer from 0 to 255"),
                ("uwsgi_modifier2 11", "uwsgi_modifier2 $value", "literal integer from 0 to 255"),
                ("uwsgi_request_buffering off", "uwsgi_request_buffering on", "uwsgi_request_buffering off"),
                ("uwsgi_buffering off", "uwsgi_buffering on", "uwsgi_buffering off"),
                ("uwsgi_buffering off", "deny all", "unsupported directive"),
            ):
                with self.subTest(diagnostic=diagnostic):
                    source.write_text(sample.replace(old, new))
                    result = subprocess.run([sys.executable, "-IB", str(TOOL), str(source),
                                             "--preview", str(destination)],
                                            capture_output=True, text=True, timeout=20)
                    preview = json.loads(result.stdout)["preview"]
                    self.assertEqual(result.returncode, 1, preview)
                    self.assertFalse(destination.exists())
                    line = next(i for i, text in enumerate(sample.splitlines(), 1) if old in text)
                    self.assertEqual((preview["source"], preview["line"]), ("nginx.conf", line))
                    self.assertIn(diagnostic, preview["diagnostic"])

    def test_scgi_preview_rejects_unsupported_input(self):
        sample = (ROOT / "tests/fixtures/nginx-migration/scgi-preview.conf").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = (Path(tmp) / name for name in ("nginx.conf", "preview.yaml"))
            for old, new, diagnostic in (
                ("127.0.0.1:9000", "$backend", "literal 127.0.0.1:port"),
                ("SCRIPT_NAME /app", "SCRIPT_NAME $uri", "literal absolute URI path"),
                ("scgi_request_buffering off", "scgi_request_buffering on", "scgi_request_buffering off"),
                ("scgi_buffering off", "scgi_buffering on", "scgi_buffering off"),
                ("scgi_buffering off", "deny all", "unsupported directive"),
            ):
                with self.subTest(diagnostic=diagnostic):
                    source.write_text(sample.replace(old, new))
                    result = subprocess.run([sys.executable, "-IB", str(TOOL), str(source),
                                             "--preview", str(destination)],
                                            capture_output=True, text=True, timeout=20)
                    preview = json.loads(result.stdout)["preview"]
                    self.assertEqual(result.returncode, 1, preview)
                    self.assertFalse(destination.exists())
                    line = next(i for i, text in enumerate(sample.splitlines(), 1) if old in text)
                    self.assertEqual((preview["source"], preview["line"]), ("nginx.conf", line))
                    self.assertIn(diagnostic, preview["diagnostic"])

    def test_fastcgi_preview_validates_static_script(self):
        source = ROOT / "tests/fixtures/nginx-migration/fastcgi-preview.conf"
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "preview.yaml"
            args = [sys.executable, "-IB", str(TOOL), str(source), "--preview", str(destination)]
            if BINARY.is_file():
                args.extend(["--validate-bin", str(BINARY)])
            result = subprocess.run(args, capture_output=True, text=True, timeout=20)
            preview = json.loads(result.stdout)["preview"]
            self.assertEqual(result.returncode, 0, preview)
            self.assertEqual(preview["validated"], BINARY.is_file())
            self.assertEqual(preview["minimum_distribution_profile"], "application")
            config = yaml.safe_load(destination.read_text())
            self.assertEqual(config["version"], 1)
            self.assertEqual([row["protocol"] for row in config["proxy"]["upstreams"]], ["fastcgi"])
            self.assertEqual(config["proxy"]["upstreams"][0]["address"], "127.0.0.1:9000")
            for row in config["proxy"]["routes"]:
                self.assertEqual((row["path_match"], row["path_prefix"]), ("exact", "/main.php"))
                self.assertEqual(row["application"], {
                    "document_root": "/fixture", "script": "main.php",
                    "script_name": "/main.php", "keep_connection": False,
                })

    def test_fastcgi_preview_rejects_dynamic_and_unsupported_policy(self):
        sample = (ROOT / "tests/fixtures/nginx-migration/fastcgi-preview.conf").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = (Path(tmp) / name for name in ("nginx.conf", "preview.yaml"))
            for old, new, diagnostic in (
                ("127.0.0.1:9000", "$backend", "literal 127.0.0.1:port"),
                ("SCRIPT_NAME /main.php", "PHP_VALUE fixture", "unsupported FastCGI parameter"),
                ("fastcgi_buffering off", "deny all", "unsupported directive"),
            ):
                with self.subTest(diagnostic=diagnostic):
                    source.write_text(sample.replace(old, new))
                    result = subprocess.run([sys.executable, "-IB", str(TOOL), str(source),
                                             "--preview", str(destination)],
                                            capture_output=True, text=True, timeout=20)
                    preview = json.loads(result.stdout)["preview"]
                    self.assertEqual(result.returncode, 1, preview)
                    self.assertFalse(destination.exists())
                    line = next(i for i, text in enumerate(sample.splitlines(), 1) if old in text)
                    self.assertEqual((preview["source"], preview["line"]), ("nginx.conf", line))
                    self.assertIn(diagnostic, preview["diagnostic"])

    def test_stream_tls_alpn_preview_preserves_order_and_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, destination = root / "stream.conf", root / "preview.yaml"
            cert, key = root / "stream.pem", root / "stream-key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-days", "1", "-subj", "/CN=stream.fixture.test",
                            "-addext", "subjectAltName=DNS:stream.fixture.test",
                            "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
            fixture = ROOT / "tests/fixtures/nginx-migration/stream-tls-alpn.conf"
            source.write_text(fixture.read_text().replace("@CERT@", str(cert)).replace("@KEY@", str(key)))
            args = [sys.executable, str(TOOL), str(source), "--preview", str(destination)]
            if BINARY.is_file():
                args += ["--validate-bin", str(BINARY)]
            result = subprocess.run(args, capture_output=True, text=True, check=False)
            report = json.loads(result.stdout)
            self.assertEqual(result.returncode, 0, report["preview"])
            self.assertEqual(report["preview"]["validated"], BINARY.is_file())
            self.assertEqual(report["preview"]["minimum_distribution_profile"], "network")
            self.assertNotIn(str(key), result.stdout)
            stream = yaml.safe_load(destination.read_text())["proxy"]["stream"]
            self.assertEqual([row["tls_alpn"] for row in stream["tcp"]],
                             [["primary.test", "secondary.test"], ["override-second.test", "override-first.test"]])
            self.assertEqual([row["listen"] for row in stream["tcp"]], ["127.0.0.1:18443", "127.0.0.1:18444"])
            for row in stream["tcp"]:
                self.assertEqual(row["tls"], {"cert_file": str(cert), "key_file": str(key),
                                               "versions": ["tls1.3", "tls1.2"]})
            self.assertEqual([row["endpoints"] for row in stream["upstreams"]],
                             [[{"address": "127.0.0.1:18080"}], [{"address": "127.0.0.1:18081"}]])

    def test_stream_tls_alpn_preview_rejects_unrepresentable_inputs(self):
        fixture = ROOT / "tests/fixtures/nginx-migration/stream-tls-alpn.conf"
        template = fixture.read_text().replace("@CERT@", "/fixture/tls.pem").replace("@KEY@", "/fixture/tls-key.pem")
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = (Path(tmp) / name for name in ("stream.conf", "preview.yaml"))
            for original, replacement, diagnostic, line in (
                ("primary.test secondary.test", "primary.test primary.test", "unique literal IDs", 6),
                ("primary.test secondary.test", " ".join(f"proto{i}" for i in range(33)), "unique literal IDs", 6),
                ("primary.test secondary.test", '"“' + "a" * 253 + '"', "255 bytes", 6),
                ("primary.test secondary.test", '""', "unique literal IDs", 6),
                ("ssl_alpn primary.test secondary.test;", "ssl_alpn primary.test; ssl_alpn other.test;",
                 "duplicate Stream TLS", 6),
                ("ssl_certificate_key /fixture/tls-key.pem;", "", "requires explicit ssl_certificate_key", 8),
                ("ssl_protocols TLSv1.3 TLSv1.2;", "ssl_protocols TLSv1.1;", "explicit TLSv1.2", 5),
                ("127.0.0.1:18443 ssl", "127.0.0.1:18443 ssl proxy_protocol", "only the ssl flag", 8),
                ("127.0.0.1:18443 ssl", "127.0.0.1:18443", "only the ssl flag", 8),
                ("ssl_alpn override-second.test override-first.test;", "ssl_preread on;",
                 "unsupported Stream TLS", 13),
            ):
                with self.subTest(diagnostic=diagnostic, line=line, replacement=replacement[:48]):
                    source.write_text(template.replace(original, replacement, 1))
                    result = subprocess.run([sys.executable, str(TOOL), str(source), "--preview", str(destination)],
                                            capture_output=True, text=True, check=False)
                    preview = json.loads(result.stdout)["preview"]
                    self.assertEqual(result.returncode, 1, preview)
                    self.assertFalse(destination.exists())
                    self.assertEqual((preview["source"], preview["line"]), ("stream.conf", line))
                    self.assertIn(diagnostic, preview["diagnostic"])
            if BINARY.is_file():
                source.write_text(template)
                result = subprocess.run([sys.executable, str(TOOL), str(source), "--preview", str(destination),
                                         "--validate-bin", str(BINARY)], capture_output=True, text=True, check=False)
                preview = json.loads(result.stdout)["preview"]
                self.assertEqual(result.returncode, 1, preview)
                self.assertFalse(destination.exists())
                self.assertEqual((preview["source"], preview["line"]), ("stream.conf", 2))
                self.assertIn("rejected by cauce check", preview["diagnostic"])

    def test_smtp_preview_resolves_inheritance_and_override_and_validates_yaml(self):
        self.check_smtp_preview(remote=False)

    def test_smtp_preview_preserves_explicit_remote_backend_tls(self):
        self.check_smtp_preview(remote=True)

    def check_smtp_preview(self, *, remote):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = ROOT / "tests/fixtures/nginx-migration/smtp-preview.conf"
            destination = root / "preview.yaml"
            cert, key = root / "smtp.pem", root / "smtp-key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-days", "1", "-subj", "/CN=smtp.fixture.test",
                            "-addext", "subjectAltName=DNS:smtp.fixture.test,DNS:implicit.fixture.test",
                            "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
            settings = {"cert_file": str(cert), "key_file": str(key),
                        "auth_http": "http://127.0.0.1:19081/auth", "backends": ["127.0.0.1:2525"]}
            expected_backends = [{"address": "127.0.0.1:2525"}]
            if remote:
                ca = root / "backend-ca.pem"
                subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                "-subj", "/CN=SMTP backend fixture CA", "-addext",
                                "basicConstraints=critical,CA:TRUE", "-keyout", str(root / "backend-ca-key.pem"),
                                "-out", str(ca)], check=True, capture_output=True)
                backend = {"address": "192.0.2.25:2465", "tls_mode": "implicit",
                           "tls": {"ca_file": str(ca), "server_name": "origin.fixture.test"}}
                settings["backends"].append(backend)
                expected_backends.append(backend)
            inputs = root / "smtp.json"
            inputs.write_text(json.dumps({f"127.0.0.1:{port}": settings for port in (1587, 1465, 2587)}))
            args = [sys.executable, str(TOOL), str(source), "--preview", str(destination),
                    "--smtp-inputs", str(inputs)]
            if BINARY.is_file():
                args += ["--validate-bin", str(BINARY)]
            result = subprocess.run(args, capture_output=True, text=True, check=False)
            report = json.loads(result.stdout)
            self.assertEqual(result.returncode, 0, report["preview"])
            self.assertEqual(report["preview"]["validated"], BINARY.is_file())
            self.assertEqual(report["preview"]["minimum_distribution_profile"], "full")
            self.assertEqual([row["mode_origin"] for row in report["preview"]["mail_mappings"]],
                             ["inherited", "local", "local"])
            self.assertNotIn(settings["auth_http"], result.stdout)
            if remote:
                self.assertNotIn("192.0.2.25", result.stdout)
                self.assertNotIn(str(ca), result.stdout)
            config = yaml.safe_load(destination.read_text())
            listeners = config["proxy"]["mail"]
            self.assertNotIn("listen", config["proxy"])
            self.assertEqual([row["tls_mode"] for row in listeners], ["starttls", "implicit", "starttls"])
            self.assertEqual([row["server_name"] for row in listeners],
                             ["smtp.fixture.test", "implicit.fixture.test", "smtp.fixture.test"])
            self.assertEqual(listeners[1]["auth_mechanisms"], ["login"])
            for listener in listeners:
                self.assertEqual(listener["tls"], {"cert_file": str(cert), "key_file": str(key)})
                self.assertEqual(listener["auth_http"], settings["auth_http"])
                self.assertEqual(listener["backends"], expected_backends)
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)

    def test_smtp_preview_fails_closed_with_source_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, destination, inputs = (root / name for name in ("mail.conf", "preview.yaml", "smtp.json"))
            template = ("mail { server_name smtp.fixture.test; smtp_auth plain;\n"
                        " server { protocol smtp; listen 127.0.0.1:1587%s; %s }\n}")
            valid = {"cert_file": "/fixture/smtp.pem", "key_file": "/fixture/smtp-key.pem",
                     "auth_http": "http://127.0.0.1:8081/auth", "backends": ["127.0.0.1:2525"]}
            backend_tls = {"ca_file": "/fixture/backend-ca.pem", "server_name": "origin.fixture.test"}
            remote = {"address": "192.0.2.25:2465", "tls_mode": "implicit", "tls": backend_tls}
            for flags, directives, values, reason, line in (
                ("", "starttls on;", valid, "effective starttls off", 2),
                ("", "starttls off;", valid, "effective starttls off", 2),
                (" ssl", "starttls only;", valid, "effective starttls off", 2),
                ("", "starttls only; starttls only;", valid, "one literal starttls", 2),
                ("", "starttls only; smtp_capabilities SPECIFIC;", valid, "smtp_capabilities", 2),
                ("", "starttls only;", {}, "explicit cert_file", 2),
                ("", "starttls only;", valid | {"backends": []}, "nonempty explicit backend", 2),
                ("", "starttls only;", valid | {"backends": [remote["address"]]}, "requires explicit TLS", 2),
                ("", "starttls only;", valid | {"backends": [{"address": remote["address"]}]},
                 "requires explicit TLS", 2),
                ("", "starttls only;", valid | {"backends": [remote | {"tls": {"server_name": "origin.fixture.test"}}]},
                 "absolute ca_file", 2),
                ("", "starttls only;", valid | {"backends": [remote | {"tls": {"ca_file": "/fixture/backend-ca.pem"}}]},
                 "DNS server_name", 2),
                ("", "starttls only;", valid | {"backends": [remote | {"tls_mode": "plaintext"}]},
                 "tls_mode implicit", 2),
                ("", "starttls only;", valid | {"backends": [remote | {"tls": backend_tls | {"verify": False}}]},
                 "unsupported SMTP backend TLS input", 2),
                ("", "starttls only;", valid | {"backends": [remote, remote]}, "distinct literal", 2),
                ("", "starttls only;", valid | {"auth_http": "http://user:marker@127.0.0.1/auth"},
                 "without credentials", 2),
                ("", "starttls only;", None, "--smtp-inputs", 1),
            ):
                with self.subTest(directives=directives, reason=reason):
                    source.write_text(template % (flags, directives))
                    args = [sys.executable, str(TOOL), str(source), "--preview", str(destination)]
                    if values is not None:
                        inputs.write_text(json.dumps({"127.0.0.1:1587": values}))
                        args += ["--smtp-inputs", str(inputs)]
                    result = subprocess.run(args, capture_output=True, text=True, check=False)
                    preview = json.loads(result.stdout)["preview"]
                    self.assertEqual(result.returncode, 1, preview)
                    self.assertFalse(destination.exists())
                    self.assertEqual((preview["source"], preview["line"]), ("mail.conf", line))
                    self.assertIn(reason, preview["diagnostic"])
                    self.assertNotIn("marker", result.stdout)

    def run_preview(self, names, locations, server_extra='', listener='127.0.0.1:8080'):
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = (Path(tmp) / f for f in ("nginx.conf", "preview.yaml"))
            source.write_text(f"""http {{
              server {{
                listen {listener};
                server_name {names};
                {server_extra}
                {locations}
              }}
            }}""")
            result = subprocess.run([sys.executable, str(TOOL), str(source), "--preview",
                                     str(destination)], capture_output=True, check=False, text=True)
            report = json.loads(result.stdout)
            config = yaml.safe_load(destination.read_text()) if destination.is_file() else None
            if config:
                self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
            if (config and not config["proxy"].get("tls")
                    and not any(route.get("content",{}).get("type")=="static" for route in config["proxy"]["routes"])
                    and BINARY.is_file()):
                validation = subprocess.run([str(BINARY), "check", str(destination)],
                                            capture_output=True, check=False)
                self.assertEqual(validation.returncode, 0, validation.stderr)
            return result.returncode, report, config

    def test_http_upstream_preview_preserves_explicit_streaming_and_bounded_connect_timeout(self):
        base = "location / { proxy_pass http://127.0.0.1:8000; %s }"
        code, report, config = self.run_preview("app.test", base % (
            "proxy_connect_timeout 250ms; proxy_buffering off; proxy_request_buffering off;"))
        self.assertEqual(code, 0, report)
        self.assertEqual(config["proxy"]["routes"][0]["http_policy"]["upstream"], {
            "connect_ms": "250ms", "request_buffer": {"mode": "streaming"},
            "response_buffer": {"mode": "streaming"},
        })
        for declaration in ("proxy_buffering on;", "proxy_connect_timeout 2s;",
                            "proxy_request_buffering off; proxy_request_buffering off;"):
            with self.subTest(declaration=declaration):
                code, _, config = self.run_preview("app.test", base % declaration)
                self.assertEqual(code, 1)
                self.assertIsNone(config)

    def test_preview_materializes_reference_socket_keepalive_default_and_override(self):
        base = "location / { proxy_pass http://127.0.0.1:8000; %s }"
        code, report, config = self.run_preview("app.test", base % "proxy_socket_keepalive ON;",
                                                "proxy_socket_keepalive off;")
        self.assertEqual(code, 0, report)
        self.assertEqual(config["proxy"]["http_policy"]["upstream"]["socket_keepalive"], "off")
        self.assertEqual(config["proxy"]["routes"][0]["http_policy"]["upstream"]["socket_keepalive"], "on")
        code, report, config = self.run_preview("app.test", base % "")
        self.assertEqual(code, 0, report)
        self.assertEqual(config["proxy"]["http_policy"]["upstream"]["socket_keepalive"], "off")

    def test_include_expansion_provenance_and_validated_preview(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            include = root / "locations"
            include.mkdir()
            source = root / "nginx.conf"
            destination = root / "cauce.yaml"
            source.write_text("events {} http { set_real_ip_from 127.0.0.1; "
                              "server { listen 127.0.0.1:8080; server_name app.test; "
                              "include locations/*.conf; } }")
            file = include / "01.conf"
            file.write_text("location / { proxy_pass http://127.0.0.1:8000; }")
            args = [sys.executable, str(TOOL), str(source), "--include-root", str(root),
                    "--preview", str(destination), "--validate-bin", str(BINARY)]
            result = subprocess.run(args, capture_output=True, text=True, check=False)
            report = json.loads(result.stdout)
            self.assertEqual(result.returncode, 0, report)
            self.assertTrue(report["preview"]["validated"])
            self.assertEqual(report["includes"][0]["files"], ["locations/01.conf"])
            self.assertEqual(next(item for item in report["directives"] if item["directive"] == "proxy_pass")["source"],
                             "locations/01.conf")
            self.assertEqual(yaml.safe_load(destination.read_text())["proxy"]["real_ip"]["trusted_proxies"],
                             ["127.0.0.1/32"])
            destination.unlink()
            file.write_text("location / { proxy_pass http://$backend; }")
            rejected = subprocess.run(args, capture_output=True, text=True, check=False)
            report = json.loads(rejected.stdout)
            self.assertEqual(rejected.returncode, 1)
            self.assertFalse(destination.exists())
            self.assertEqual(report["variable_uses"][0]["variables"], ["backend"])

    def test_include_cycle_and_root_escape_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "allowed"
            root.mkdir()
            source = root / "nginx.conf"
            args = [sys.executable, str(TOOL), str(source), "--include-root", str(root)]
            source.write_text("include nginx.conf;")
            cycle = subprocess.run(args, capture_output=True, text=True, check=False)
            self.assertEqual(cycle.returncode, 2)
            self.assertIn("include cycle", cycle.stdout)
            outside = root.parent / "outside.conf"
            outside.write_text("secret-content")
            (root / "outside.conf").symlink_to(outside)
            source.write_text("include outside.conf;")
            escape = subprocess.run(args, capture_output=True, text=True, check=False)
            self.assertEqual(escape.returncode, 2)
            self.assertIn("include outside root", escape.stdout)
            self.assertNotIn("secret-content", escape.stdout)

    def test_application_and_mail_recognition_require_manual_mapping(self):
        for protocol in ("fastcgi", "uwsgi", "scgi"):
            code, report, config = self.run_preview("example.org",
                f"location / {{ {protocol}_pass 127.0.0.1:2000; }}")
            self.assertEqual(code, 1)
            self.assertIsNone(config)
            item = next(row for row in report["directives"] if row["directive"] == f"{protocol}_pass")
            self.assertEqual(item["status"], "manual_review")
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = (Path(tmp) / f for f in ("nginx.conf", "preview.yaml"))
            source.write_text("mail { auth_http http://127.0.0.1:8081/secret; "
                              "server { protocol smtp; starttls only; listen 127.0.0.1:1587; } }")
            result = subprocess.run([sys.executable, str(TOOL), str(source), "--preview",
                                     str(destination)], capture_output=True, check=False, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(destination.exists())
            self.assertNotIn("/secret", result.stdout)
            report = json.loads(result.stdout)
            items = {row["directive"]: row["status"] for row in report["directives"]}
            self.assertEqual(items["mail"], "structure")
            self.assertEqual(items["auth_http"], "manual_review")

    def test_stream_preview_validates_literal_listeners_and_requires_proxy_trust(self):
        template = """
        stream {
            server {
                listen 127.0.0.1:15432 proxy_protocol;
                set_real_ip_from 127.0.0.1/32;
                proxy_protocol on;
                proxy_half_close on;
                proxy_pass unix:/tmp/fixture.sock;
            }
            server {
                listen [::1]:1053 udp;
                proxy_responses 1;
                proxy_pass [::1]:5353;
                proxy_timeout 5s;
            }
            server {
                listen 127.0.0.1:8443;
                ssl_preread on;
                proxy_pass 127.0.0.1:9443;
            }
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            source, destination = (Path(tmp) / f for f in ("nginx.conf", "preview.yaml"))
            args = [sys.executable, str(TOOL), str(source), "--preview", str(destination)]
            source.write_text(template)
            result = subprocess.run(args, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stdout)
            stream = yaml.safe_load(destination.read_text())["proxy"]["stream"]
            self.assertEqual(stream["tcp"][0]["options"]["proxy_out"], "v1")
            self.assertEqual(stream["udp"][0]["options"]["idle_timeout"], "5s")
            self.assertEqual(stream["tls_passthrough"][0]["routes"], [])
            if BINARY.is_file():
                subprocess.run([str(BINARY), "check", str(destination)],
                               capture_output=True, check=True)
            destination.unlink()
            source.write_text(template.replace("set_real_ip_from 127.0.0.1/32;", ""))
            self.assertEqual(subprocess.run(args, capture_output=True).returncode, 1)
            self.assertFalse(destination.exists())

    def test_literal_locations_and_aliases_have_review_and_validation_metadata(self):
        code, report, config = self.run_preview("API.example.org *.example.org mail.* API.example.org",
            "location /health { proxy_pass http://127.0.0.1:2010; } "
            "location = /health { proxy_pass http://127.0.0.1:2011; }")
        self.assertEqual(code, 0)
        self.assertEqual(report["preview"]["confidence"], "manual_review")
        self.assertEqual(report["preview"]["validation"][:2], ["cauce", "check"])
        rows = config["proxy"]["routes"]
        self.assertEqual(len(rows), 12)
        self.assertEqual(sum(r.get("path_match") == "exact" for r in rows), 6)
        self.assertEqual(sum(r.get("path_match") == "literal_prefix" for r in rows), 6)
        self.assertIn("*.example.org:8080", {r["host"] for r in rows})

    def test_no_regex_prefix_is_preserved(self):
        code, _, config = self.run_preview("example.org",
            "location ^~ /images { proxy_pass http://127.0.0.1:2010; }")
        self.assertEqual(code, 0)
        self.assertTrue(all(route["path_match"] == "prefix_no_regex"
                            for route in config["proxy"]["routes"]))

    def test_literal_nested_routes_preserve_authorities_and_header_inheritance(self):
        code, report, config = self.run_preview("example.org", """
            location /api {
                proxy_pass http://127.0.0.1:2010;
                proxy_set_header X-Tenant parent;
                location = /api/lookup {
                    proxy_pass http://127.0.0.1:2011;
                    proxy_hide_header X-Private;
                }
            }
        """)
        self.assertEqual(code, 0)
        routes = config["proxy"]["routes"]
        self.assertEqual(len(routes), 4)
        self.assertEqual(report["preview"]["minimum_distribution_profile"], "core")
        self.assertEqual({key for row in report["preview"]["route_mappings"] for key in row["target_routes"]},
                         {route["id"] for route in routes})
        parents = {route["id"]: route["host"] for route in routes if "parent" not in route}
        for child in [route for route in routes if "parent" in route]:
            self.assertEqual(child["host"], parents[child["parent"]])
            self.assertEqual(child["headers"], {"request": {"set": {"x-tenant": "parent"}},
                                                "response": {"remove": ["x-private"]}})
        for invalid in ("= /api", "/elsewhere"):
            code, _, config = self.run_preview("example.org", f"""
                location {invalid} {{
                    proxy_pass http://127.0.0.1:2010;
                    location /api/lookup {{ proxy_pass http://127.0.0.1:2011; }}
                }}
            """)
            self.assertEqual(code, 1)
            self.assertIsNone(config)

    def test_literal_proxy_headers_are_previewed_without_reporting_values(self):
        code, report, config = self.run_preview("example.org",
            'location / { proxy_pass http://127.0.0.1:2010; '
            'proxy_set_header x-tenant local-marker; proxy_set_header x-old ""; '
            'proxy_hide_header X-Internal; }')
        self.assertEqual(code, 0)
        self.assertNotIn("local-marker", json.dumps(report))
        self.assertEqual(config["proxy"]["routes"][0]["headers"], {
            "request": {"set": {"x-tenant": "local-marker"}, "remove": ["x-old"]},
            "response": {"remove": ["x-internal"]},
        })
        for directive in ["proxy_set_header X-Forwarded-For 192.0.2.1;", "proxy_set_header X-Tenant $host;"]:
            with self.subTest(directive=directive):
                code, _, config = self.run_preview("example.org",
                    "location / { proxy_pass http://127.0.0.1:2010; " + directive + " }")
                self.assertEqual(code, 1)
                self.assertIsNone(config)

    def test_internal_preview_preserves_the_flag_and_rejects_invalid_arguments(self):
        code, _, config = self.run_preview("example.org", """
            location /private {
                internal;
                return 200 hidden;
                location /private/child { return 200 nested; }
            }
        """)
        self.assertEqual(code, 0)
        schema = json.loads((ROOT / "schemas/cauce.schema.json").read_text())
        Draft202012Validator(schema).validate(config)
        routes = config["proxy"]["routes"]
        self.assertTrue(all(row["internal"] is True for row in routes if row["path_prefix"] == "/private"))
        self.assertTrue(all("parent" in row for row in routes if row["path_prefix"] == "/private/child"))
        code, _, config = self.run_preview("example.org", "location / { internal off; return 200 ok; }")
        self.assertNotEqual(code, 0)
        self.assertIsNone(config)

    def test_direct_body_expression_preview_handles_only_cross_engine_variables(self):
        body = "$request_method $uri $args $scheme"
        code, report, config = self.run_preview("example.org", f'location / {{ return 200 "{body}"; }}')
        self.assertEqual(code, 0)
        self.assertEqual(report["preview"]["confidence"], "manual_review")
        self.assertTrue(all(row["content"]["body_expression"] == body for row in config["proxy"]["routes"]))
        for expression in ("$request_id", "${uri}", "$unknown"):
            with self.subTest(expression=expression):
                code, _, config = self.run_preview("example.org", f'location / {{ return 200 "{expression}"; }}')
                self.assertNotEqual(code, 0)
                self.assertIsNone(config)

    def test_response_additions_preview_preserves_status_modes_and_rejects_merge(self):
        code, _, config = self.run_preview("example.org", """
            location /api {
                add_header X-Result first;
                add_header X-Result second always;
                return 200 ok;
                location = /api/disabled { add_header_inherit off; return 200 ok; }
                location = /api/default { return 200 ok; }
            }
        """)
        self.assertEqual(code, 0)
        routes = {row["path_prefix"]: row for row in config["proxy"]["routes"]}
        self.assertEqual(routes["/api/disabled"]["headers"]["response_add"], [])
        self.assertEqual(routes["/api/default"]["headers"]["response_add"], [
            {"name": "x-result", "value": "first", "always": False},
            {"name": "x-result", "value": "second", "always": True},
        ])
        code, _, config = self.run_preview("example.org", "location / { add_header_inherit merge; return 200 ok; }")
        self.assertEqual(code, 1)
        self.assertIsNone(config)

    def test_real_ip_and_literal_redirect_preview(self):
        code, _, config = self.run_preview("example.org",
            'location / { proxy_pass http://127.0.0.1:2010; } location = /old { return 308 /new; }',
            'set_real_ip_from 10.0.0.0/8; set_real_ip_from 2001:db8::/32; '
            'real_ip_header X-Forwarded-For; real_ip_recursive on;')
        self.assertEqual(code, 0)
        self.assertEqual(config["proxy"]["real_ip"]["trusted_proxies"], ["10.0.0.0/8", "2001:db8::/32"])
        self.assertTrue(config["proxy"]["real_ip"]["recursive"])
        redirects = [route for route in config["proxy"]["routes"] if "action" in route]
        self.assertTrue(all(route["action"]["status"] == 308 and not route["upstreams"] for route in redirects))

    def test_literal_tls_and_mandatory_client_auth_preview(self):
        files = ("ssl_certificate /etc/tls/server.pem; ssl_certificate_key /etc/tls/key.pem; "
                 "ssl_protocols TLSv1.3;")
        location = "location / { proxy_pass http://127.0.0.1:2010; }"
        auth = "ssl_verify_client on; ssl_client_certificate /etc/tls/clients.pem;"
        code, _, config = self.run_preview("api.example.org", location, files + auth, "127.0.0.1:8443 ssl")
        self.assertEqual(code, 0)
        self.assertEqual(config["proxy"]["tls"], {
            "cert_file": "/etc/tls/server.pem", "key_file": "/etc/tls/key.pem",
            "versions": ["tls1.3"], "client_ca_file": "/etc/tls/clients.pem",
        })
        for options, listener in (
            (files + auth, "127.0.0.1:8443"),
            (files + auth.replace(" on;", " optional;"), "127.0.0.1:8443 ssl"),
            (files.replace("TLSv1.3", "TLSv1.1"), "127.0.0.1:8443 ssl"),
        ):
            with self.subTest(options=options, listener=listener):
                code, _, config = self.run_preview("api.example.org", location, options, listener)
                self.assertEqual(code, 1)
                self.assertIsNone(config)

    def test_explicit_static_root_alias_and_direct_preview(self):
        code, report, config = self.run_preview("example.org",
            "location / { root /srv/web; index index.html home.html; try_files $uri $uri/ =404; } "
            "location /assets/ { alias /srv/assets/; } location = /probe { return 200 ready; }")
        self.assertEqual(code, 0)
        self.assertEqual(report["preview"]["confidence"], "manual_review")
        self.assertFalse(config["proxy"]["upstreams"])
        rows = {route["path_prefix"]:route["content"] for route in config["proxy"]["routes"]}
        self.assertEqual(rows["/"]["try_files"], ["$uri", "$uri/"])
        self.assertEqual(rows["/assets/"]["alias"], "/srv/assets/")
        self.assertEqual(rows["/probe"]["body"], "ready")
        for directive in ("root /srv/web; autoindex_format csv;", "root /srv/web; try_files $uri @application;",
                          "alias /srv/assets;", "root $base;"):
            with self.subTest(directive=directive):
                code, _, config = self.run_preview("example.org", "location /static/ { " + directive + " }")
                self.assertEqual(code, 1)
                self.assertIsNone(config)

    def test_directory_policies_preview(self):
        code, _, config = self.run_preview("example.org",
            "location / { root /srv/web; index home.html; random_index off; autoindex on; "
            "autoindex_format json; autoindex_exact_size off; autoindex_localtime on; }")
        self.assertEqual(code, 0)
        for route in config["proxy"]["routes"]:
            self.assertEqual(route["http_policy"], {
                "index": ["home.html"], "random_index": False,
                "autoindex": {"enabled": True, "format": "json", "exact_size": False, "localtime": True},
            })

    def test_unsupported_host_or_location_refuses_partial_preview(self):
        for names, locations in [
            ("foo.*.org", "location / { proxy_pass http://127.0.0.1:2010; }"),
            ("foo.org", "location ~ /regex { proxy_pass http://127.0.0.1:2010; }"),
            ("foo.org", "location = / { proxy_pass http://127.0.0.1:2010; } include other.conf;"),
        ]:
            with self.subTest(names=names, locations=locations):
                code, report, config = self.run_preview(names, locations)
                self.assertEqual(code, 1)
                self.assertEqual(report["preview"]["confidence"], "unsupported_subset")
                self.assertIsNone(config)

    def test_deployment_fixtures_validate_or_report_blocking_directives(self):
        fixtures = ROOT / "tests/fixtures/nginx-migration"
        cases = {
            "api-gateway": (), "static-site": (), "stream-gateway": (),
            "php-fpm": ("fastcgi_param", "fastcgi_pass"),
            "python-application": ("uwsgi_pass", "scgi_pass"),
            "cache-proxy": ("proxy_cache_path", "proxy_cache_background_update"),
            "mail-proxy": ("auth_http", "starttls"),
        }
        for name, blocking in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                source = root / (name + ".conf")
                destination = root / "preview.yaml"
                source.write_text((fixtures / source.name).read_text().replace("/srv/www/cauce-fixture", str(root)))
                result = subprocess.run([sys.executable, str(TOOL), str(source), "--include-root", str(root),
                                         "--preview", str(destination), "--validate-bin", str(BINARY)],
                                        capture_output=True, check=False, text=True)
                report = json.loads(result.stdout)
                if blocking:
                    self.assertEqual(result.returncode, 1, report)
                    self.assertFalse(destination.exists())
                    for directive in blocking:
                        self.assertTrue(any(row["directive"] == directive and row["source"] == source.name
                                            and row["line"] > 0 and row["status"] != "structure"
                                            for row in report["directives"]), (directive, report))
                else:
                    self.assertEqual(result.returncode, 0, report)
                    self.assertTrue(report["preview"]["validated"])
                    self.assertTrue(destination.is_file())
