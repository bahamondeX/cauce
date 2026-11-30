"""Focused negative tests for compatibility evidence and source identity."""

import copy
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
from socketserver import BaseRequestHandler, UDPServer
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from compatibility_artifacts import commit_identity, digest, git, harness_identity, verify_artifact
from compatibility_proofs import aggregate_module, differential_match, normalize, validate_execution, validate_matrix


class ProofTests(unittest.TestCase):
    def test_smtp_rejection_or_timeout_cannot_count_as_starttls(self):
        observe = runpy.run_path(str(ROOT / "scripts/nginx-compatibility.py"))["observe"]
        from stream.interop import ThreadTcp, start_server

        class BeforeHandshake(BaseRequestHandler):
            def handle(self):
                self.request.settimeout(2)
                with self.request.makefile("rb") as commands:
                    self.request.sendall(b"220 local\r\n")
                    if commands.readline(512) != b"EHLO probe.test\r\n":
                        return
                    self.request.sendall(b"250-local\r\n250 STARTTLS\r\n")
                    if commands.readline(512) != b"STARTTLS\r\n":
                        return
                    if self.server.reject:
                        self.request.sendall(b"454 TLS unavailable\r\n")
                    else:
                        self.request.recv(1)

        spec = {"wire_stream": "smtp-starttls", "timeout_ms": 250,
                "tls_ca_file": "unused.pem", "tls_server_name": "smtp.fixture.test"}
        with ExitStack() as resources:
            server = start_server(resources, ThreadTcp, BeforeHandshake)
            for mode in ("smtp-starttls", "smtp-starttls-wrong-name"):
                with self.subTest(mode=mode):
                    case = {**spec, "wire_stream": mode}
                    server.reject = True
                    with self.assertRaisesRegex(RuntimeError, "STARTTLS expected 220, got 454"):
                        observe(server.server_address[1], case)
                    server.reject = False
                    with self.assertRaises(TimeoutError):
                        observe(server.server_address[1], case)

    def test_stream_tls_other_handshake_errors_cannot_match_alpn_rejection(self):
        observe = runpy.run_path(str(ROOT / "scripts/nginx-compatibility.py"))["observe"]
        spec = {"wire_stream": "tls", "timeout_ms": 1000, "tls_ca_file": "fixture.pem",
                "tls_server_name": "default.test", "alpn_offered": ["unsupported.test"],
                "expected_alpn": None, "send_base64": "", "expected_body_base64": ""}
        errors = (ssl.SSLCertVerificationError("certificate failure"),
                  ssl.SSLError("other TLS failure"),
                  ConnectionResetError("reset"), TimeoutError("deadline"))
        with patch("socket.create_connection"), patch("ssl.create_default_context") as context:
            client = context.return_value.wrap_socket.return_value.__enter__.return_value
            for error in errors:
                with self.subTest(error=type(error).__name__):
                    client.do_handshake.side_effect = error
                    with self.assertRaises(type(error)) as captured:
                        observe(1, spec)
                    self.assertIs(captured.exception, error)

    def test_stream_udp_timeout_is_an_observation_failure(self):
        observe = runpy.run_path(str(ROOT / "scripts/nginx-compatibility.py"))["observe"]
        spec = {"wire_stream": "udp", "timeout_ms": 50, "send_datagrams_base64": ["eA=="],
                "expected_datagrams_base64": [""]}
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
            silent.bind(("127.0.0.1", 0))
            with self.assertRaises(TimeoutError):
                observe(silent.getsockname()[1], spec)

    def test_stream_udp_compares_datagram_boundaries(self):
        spec = {"wire_stream": "udp", "expected_datagrams_base64": ["YQ==", "Yg=="]}
        expected = normalize({"datagrams_base64": ["YQ==", "Yg=="]}, spec)
        merged = normalize({"datagrams_base64": ["YWI="]}, spec)
        self.assertTrue(differential_match(spec, expected, expected))
        self.assertFalse(differential_match(spec, merged, merged))

    def test_stream_udp_missing_second_reply_fails(self):
        observe = runpy.run_path(str(ROOT / "scripts/nginx-compatibility.py"))["observe"]
        from stream.interop import Udp, start_server

        spec = {"wire_stream": "udp", "timeout_ms": 250, "send_datagrams_base64": ["YQ=="],
                "expected_datagrams_base64": ["YQ==", "Yg=="]}
        with ExitStack() as resources:
            origin = start_server(resources, UDPServer, Udp)
            observed, _, raw = observe(origin.server_address[1], spec)
        self.assertEqual(raw, {"datagrams_base64": ["YQ=="], "timed_out": True})
        self.assertFalse(differential_match(spec, observed, observed))

    def test_stream_udp_silence_rejects_even_an_empty_datagram(self):
        observe = runpy.run_path(str(ROOT / "scripts/nginx-compatibility.py"))["observe"]
        from stream.interop import start_server

        class EmptyReply(BaseRequestHandler):
            def handle(self):
                _, transport = self.request
                transport.sendto(b"", self.client_address)

        spec = {"wire_stream": "udp", "timeout_ms": 1000, "silence_ms": 250,
                "send_datagrams_base64": ["eA=="], "expected_datagrams_base64": []}
        with ExitStack() as resources:
            origin = start_server(resources, UDPServer, EmptyReply)
            observed, _, _ = observe(origin.server_address[1], spec)
        self.assertEqual(observed, {"datagrams_base64": [""]})
        self.assertFalse(differential_match(spec, observed, observed))

    def test_stream_tcp_observes_orderly_eof_and_expected_bytes(self):
        spec = {"wire_stream": "tcp", "expected_body": "ok"}
        raw = {"body_base64": "b2s=", "eof": True}
        normalized = normalize(raw, spec)
        self.assertTrue(differential_match(spec, normalized, normalized))
        different = normalize({"body_base64": "YXg=", "eof": True}, spec)
        self.assertFalse(differential_match(spec, different, different))
        with self.assertRaisesRegex(ValueError, "close observation"):
            normalize({"body_base64": "b2s=", "eof": False}, spec)

    def test_artifact_cannot_be_relabeled(self):
        source, _ = commit_identity(git("rev-parse", "2d4de14"))
        previous = git("rev-parse", "47da8fe")
        work = ROOT / "work/compatibility-tests"
        work.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work) as folder:
            binary = Path(folder) / "binary"
            binary.write_bytes(b"synthetic executable bytes")
            receipt = {"runtime": "cauce", "schema_version": 1, "source": source, "profile": "full",
                       "compiler": {"version": "synthetic"}, "commands": [["build"]], "platform": "synthetic",
                       "executable_sha256": digest(binary)}
            verify_artifact(binary, receipt, source["revision"])
            with self.assertRaisesRegex(ValueError, "source revision mismatch"):
                verify_artifact(binary, receipt, previous)
            false_receipt = copy.deepcopy(receipt)
            false_receipt["source"]["revision"] = previous
            with self.assertRaisesRegex(ValueError, "source or profile"):
                verify_artifact(binary, false_receipt, previous)
            binary.write_bytes(b"substituted executable")
            with self.assertRaisesRegex(ValueError, "executable digest"):
                verify_artifact(binary, receipt, source["revision"])

    def test_module_uses_aggregation_and_separate_interaction(self):
        audit = runpy.run_path(str(ROOT / "scripts/nginx-gap-audit.py"))
        with self.assertRaisesRegex(ValueError, "module aggregation"):
            audit["coverage"]("module", None, {"status": "verified_equivalent"}, "oss")
        good = {"registration": "r1", "qualified": True}
        self.assertFalse(aggregate_module(["r1", "r2"], [good], {"kind": "module-interaction", "passed": True}))
        self.assertFalse(aggregate_module(["r1"], [good], {"kind": "registration", "passed": True}))
        self.assertTrue(aggregate_module(["r1"], [good], {"kind": "module-interaction", "passed": True}))

    def test_exact_fixture_matrix(self):
        spec = {"name": "request", "status": 200, "target": "/a", "expected_body": "x"}
        rejection = {"name": "invalid", "reference": "wrong;", "error": {"nginx": "bad", "cauce": "bad"}}
        manifest = {"applicability": {"profiles": ["full"]}, "excluded_comparisons": "runtime headers",
                    "required": {key: ["request"] for key in
                                 ("valid_arguments", "defaults", "contexts", "inheritance", "boundary",
                                  "interactions", "observable")} | {"invalid_arguments": ["invalid"]}}
        validate_matrix(manifest, [spec], [rejection], [])
        for cases in ([], [spec, spec], [spec, spec | {"name": "unrelated"}]):
            with self.subTest(cases=cases), self.assertRaises(ValueError):
                validate_matrix(manifest, cases, [rejection], [])

        raw = {"status": 200, "headers": [], "body_base64": "eA=="}
        normalized = normalize(raw, spec)
        observation = {"case": "request", "target": "/a", "input": spec, "passed": True, "compared_body": True,
                       "raw": dict.fromkeys(("nginx", "cauce"), raw), "nginx": normalized, "cauce": normalized}
        bad_inputs = {"invalid": {"nginx": "wrong;", "cauce": "invalid: true"}}
        failure = {"case": "invalid", "input": rejection, "configurations": bad_inputs["invalid"], "passed": True,
                   "observations": dict.fromkeys(("nginx", "cauce"),
                                                 {"exit_status": 1, "expected_diagnostic": True, "stderr": "bad"})}
        result = {"cases": [observation], "configuration_rejections": [failure],
                  "lifecycle": dict.fromkeys(("nginx", "cauce"),
                                             {"started": True, "forced_kill": False, "exit_status": 0})}
        validate_execution(result, [spec], [rejection], bad_inputs)
        for forged in (observation | {"input": spec | {"target": "/other"}},
                       observation | {"passed": "skipped"}, observation | {"raw": {}},
                       observation | {"nginx": normalized | {"status": 201}}):
            with self.subTest(forged=forged), self.assertRaises(ValueError):
                validate_execution(result | {"cases": [forged]}, [spec], [rejection], bad_inputs)

    def test_grpc_status_must_appear_in_trailers(self):
        spec = {"status": 200, "wire_h2": "grpc", "trailers": ["grpc-status"],
                "expected_trailers": {"grpc-status": ["0"]}}
        raw = {"status": 200, "headers": [["grpc-status", "0"]], "body_base64": ""}
        valid = normalize(raw | {"trailers": [["grpc-status", "0"]]}, spec)
        missing = normalize(raw | {"trailers": []}, spec)
        repeated = normalize(raw | {"trailers": [["grpc-status", "0"]] * 2}, spec)
        self.assertTrue(differential_match(spec, valid, valid))
        self.assertFalse(differential_match(spec, missing, missing))
        self.assertFalse(differential_match(spec, repeated, repeated))

    def test_old_proof_inputs_are_stale_after_contract_change(self):
        with self.assertRaisesRegex(ValueError, "stale or modified proof input"):
            harness_identity(git("rev-parse", "2d4de14"), ["compatibility/verification-manifests.json"])

    def test_saved_report_has_no_qualification_import_path(self):
        cli = ROOT / "scripts/nginx-compatibility.py"
        rejected = subprocess.run([sys.executable, "-IB", cli, "qualify", "--report",
                                   str(ROOT / "bench/program/evidence/milestone-11/internal-proof.json")],
                                  cwd=ROOT, capture_output=True)
        self.assertNotEqual(rejected.returncode, 0)
        mapping = json.loads((ROOT / "compatibility/nginx-coverage.json").read_text())["mappings"]
        self.assertEqual(mapping["ngx_http_core_module.internal"]["status"], "partial")


if __name__ == "__main__":
    unittest.main()
