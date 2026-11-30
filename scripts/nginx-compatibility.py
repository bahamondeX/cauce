#!/usr/bin/env python3
"""Audit the pinned registry and run reusable NGINX loopback comparisons."""

import argparse
import base64
from collections import Counter
from contextlib import ExitStack, contextmanager
import http.client
import re
import json
import os
from pathlib import Path
import signal
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "compatibility/nginx-gap-backlog.jsonl"
MANIFEST = ROOT / "compatibility/verification-manifests.json"
sys.path.insert(0, str(ROOT / "tests/compatibility"))
sys.path.insert(1, str(ROOT / "tests"))
sys.path.insert(2, str(ROOT / "scripts"))
import fixtures
from compatibility_artifacts import (PROFILES, REFERENCE_VERSION, build_reference, digest, git, harness_identity, object_digest,
                                     qualify_builds, verify_artifact, work_directory)
from compatibility_proofs import (SMTP_EXPECTED, TLS_ALPN_ALERT, UDP_MAX_DATAGRAM_BYTES, aggregate_module, differential_match,
                                  normalize, raw_headers_match, smtp_deadline, tls_stimulus, udp_stimulus,
                                  validate_execution, validate_matrix)
from compatibility_blockers import classify, migration_view, targeted_queue


def local_output(value):
    result = Path(value).resolve()
    try:
        return work_directory(result)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def queue(rows):
    for row in rows:
        if row["kind"] != "directive" or row["verified_equivalent"]:
            continue
        fixture = fixtures.MODULES.get(row["module"])
        yield {
            "id": row.get("task_id"),
            "reference": row["reference"],
            "module": row["module"],
            "directive": row["directive"],
            "context": row["context"],
            "priority": row["priority"],
            "status": row["status"],
            "assessment": row.get("assessment", row["status"]),
            "source": row["source"],
            "steps": ["review_source", "compare_existing_behavior", "fill_missing_semantics",
                      "verify_differential_cases", "update_registry"],
            "test_arguments": ["test", "--module", row["module"]] if fixture else None,
        }


def reviewed_scalars():
    path = ROOT / "compatibility/reviewed-scalar-contracts.jsonl"
    if not path.is_file():
        return {}
    return {entry["registration"]: entry for entry in map(json.loads, path.read_text().splitlines())}


def directive_progress(rows, reviewed):
    result = Counter()
    for row in rows:
        result["inventory"] += 1
        result["reviewed_parser_or_semantics"] += int(
            row["semantic_audit"] != "pending" or row["task_id"] in reviewed)
        result["mapped"] += int(row["assessment"] != "unmapped")
        result["partially_implemented"] += int(row["assessment"] == "partially_implemented")
        result["implemented_but_unverified"] += int(row["assessment"] == "implemented_unverified")
        result["verified_equivalent"] += int(row["verified_equivalent"])
        result["current_release_qualified"] += 0
    return result


def report():
    rows = [json.loads(line) for line in REGISTRY.read_text().splitlines()]
    counts = Counter((r["reference"], r["kind"], r["status"]) for r in rows)
    assessments = Counter((r["reference"], r["kind"], r.get("assessment", r["status"])) for r in rows)
    reviewed = reviewed_scalars()
    oss = [row for row in rows if row["kind"] == "directive" and row["reference"] == "oss"]
    by_module = {module: directive_progress((row for row in oss if row["module"] == module), reviewed)
                 for module in sorted({row["module"] for row in oss})}
    by_family = {family: directive_progress((row for row in oss if reviewed.get(row["task_id"], {}).get("family") == family), reviewed)
                 for family in sorted({entry["family"] for entry in reviewed.values()})}
    return {
        "reference_version": "1.30.8",
        "kind": "static-inventory",
        "qualification_authority": "Run qualify to generate a release dashboard.",
        "directive_progress": directive_progress(oss, reviewed),
        "by_module": by_module,
        "by_reviewed_family": by_family,
        "registry_sha256": digest(REGISTRY),
        "counts": [{"reference": reference, "kind": kind, "status": status, "count": count}
                   for (reference, kind, status), count in sorted(counts.items())],
        "verified_equivalent": sum(r["verified_equivalent"] for r in rows),
        "assessments": [{"reference": ref, "kind": kind, "assessment": value, "count": count}
                        for (ref, kind, value), count in sorted(assessments.items())],
        "fixture_modules": sorted(fixtures.MODULES),
    }


def manifest(registration):
    reviewed = json.loads(MANIFEST.read_text())["registrations"]
    for line in REGISTRY.read_text().splitlines():
        row = json.loads(line)
        if row.get("task_id") != registration:
            continue
        contract = reviewed.get(registration)
        family_review = reviewed_scalars().get(registration)
        common = ("valid_arguments", "invalid_arguments", "defaults", "contexts",
                  "inheritance", "boundary", "interactions", "observable", "reload")
        return {
            "registration": registration, "module": row["module"], "source": row["source"],
            "reference_line": row["registration"]["line"], "context": row["context"],
            "arity": row["accepted_arity"], "argument_grammar": row["arguments"],
            "default": row["reference_default"], "inheritance": row["reference_inheritance"],
            "assessment": row["assessment"], "executed_evidence": row["evidence"],
            "known_differences": row["semantic_differences"], "contract": contract,
            "blockers": classify(contract) if contract else None,
            "family_review": family_review,
            "obligations_pending_review": [] if contract else list(common),
        }
    raise ValueError(f"unknown directive registration {registration}")


def available_ports(count):
    with ExitStack() as sockets:
        listeners = [sockets.enter_context(socket.socket()) for _ in range(count)]
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]


@contextmanager
def launch(binary, args, port, folder):
    stderr = folder / "stderr.log"
    began = time.monotonic()
    with stderr.open("wb") as log:
        process = subprocess.Popen([binary, *args], cwd=folder, stdout=log, stderr=log)
    lifecycle = {"started": False, "forced_kill": False}
    try:
        deadline = time.monotonic() + 8
        while process.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), 0.1):
                    lifecycle["started"] = True
                    lifecycle["ready_seconds"] = time.monotonic() - began
                    break
            except OSError:
                time.sleep(0.025)
        if not lifecycle["started"]:
            raise RuntimeError(f"{binary.name} startup failed\n{stderr.read_text()[-3000:]}")
        yield process, lifecycle
    finally:
        before = time.monotonic()
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            lifecycle["forced_kill"] = True
            process.kill()
            process.wait()
        lifecycle.update(exit_status=process.returncode, shutdown_seconds=time.monotonic() - before)


def resource_sample(process):
    result = subprocess.run(["ps", "-o", "rss=,time=", "-p", str(process.pid)],
                            capture_output=True, text=True, check=False)
    fields = result.stdout.split()
    if len(fields) != 2:
        return None
    resources = {"rss_kib": int(fields[0]), "cpu_time_ps": fields[1]}
    if sys.platform.startswith("linux"):
        proc = Path("/proc") / str(process.pid)
        per_process = {"Rss:": "smaps_rss_kib", "Pss:": "pss_kib", "Private_Dirty:": "private_dirty_kib"}
        try:
            for line in (proc / "smaps_rollup").read_text().splitlines():
                key, _, value = line.partition(" ")
                if key in per_process:
                    resources[per_process[key]] = int(value.split()[0])
            stats = (proc / "stat").read_text().rpartition(")")[2].split()
            ticks = int(stats[11]) + int(stats[12])
            resources["cpu_seconds"] = ticks / os.sysconf("SC_CLK_TCK")
        except OSError:
            pass
    return resources


def observe_h2(port, case):
    fixture = ROOT / "tests/compatibility/h2_keepalive_origin.mjs"
    node = shutil.which("node")
    if not node:
        raise RuntimeError("Node.js is required for HTTP/2 wire observation")
    row, = json.loads(subprocess.check_output(
        [node, fixture, "client", str(port), case["wire_h2"], case["host"], case["target"]],
        cwd=ROOT, timeout=5,
    ))
    body = bytes.fromhex(row["body_hex"])
    if len(body) > 1024 * 1024:
        raise RuntimeError("fixture response exceeds 1 MiB")
    headers = row["headers"]
    status = headers.pop(":status")

    def items(fields):
        return [(key, value) for key, value in zip(fields[::2], fields[1::2], strict=True)
                if not key.startswith(":")]

    raw = {"status": status, "headers": items(row["raw_headers"]), "trailers": items(row["raw_trailers"]),
           "body_base64": base64.b64encode(body).decode()}
    observation = normalize(raw, case)
    return observation, sorted(set(headers) - observation["headers"].keys()), raw


def observe_stream_tls(port, case):
    payload, response_size, timeout = tls_stimulus(case)
    context = ssl.create_default_context(cafile=case["tls_ca_file"])
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    if case["alpn_offered"]:
        context.set_alpn_protocols(case["alpn_offered"])
    deadline = time.monotonic() + timeout

    def remaining():
        budget = deadline - time.monotonic()
        if budget <= 0:
            raise TimeoutError("fixture Stream TLS deadline expired")
        return budget

    raw = {"alpn": None, "alert": None, "sent_base64": "", "body_base64": ""}
    with socket.create_connection(("127.0.0.1", port), timeout=remaining()) as transport:
        with context.wrap_socket(transport, server_hostname=case["tls_server_name"],
                                 do_handshake_on_connect=False) as client:
            client.settimeout(remaining())
            try:
                client.do_handshake()
            except ssl.SSLError as error:
                reason = getattr(error, "reason", None)
                # Some Python/OpenSSL builds expose this alert only in the OpenSSL message.
                unmapped_alert = (reason is None and getattr(error, "library", None) == "SSL"
                                  and error.errno == ssl.SSL_ERROR_SSL and re.fullmatch(
                                      r"\[SSL\] tlsv1 alert no application protocol \(_ssl\.c:\d+\)", str(error)))
                if isinstance(error, ssl.SSLCertVerificationError) or not (reason == TLS_ALPN_ALERT or unmapped_alert):
                    raise
                raw["alert"] = TLS_ALPN_ALERT
            else:
                raw["alpn"] = client.selected_alpn_protocol()
                if payload:
                    client.settimeout(remaining())
                    client.sendall(payload)
                    raw["sent_base64"] = case["send_base64"]
                    body = bytearray()
                    while len(body) < response_size:
                        client.settimeout(remaining())
                        if not (chunk := client.recv(response_size - len(body))):
                            break
                        body.extend(chunk)
                    raw["body_base64"] = base64.b64encode(body).decode()
    return normalize(raw, case), [], raw


def observe_smtp_tls(port, case):
    deadline = time.monotonic() + smtp_deadline(case)
    pending = b""
    budget = 4096

    def remaining():
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise TimeoutError("fixture SMTP deadline expired")
        return timeout

    def read_reply(client, expected, stage):
        nonlocal pending, budget
        lines = []
        for _ in range(16):
            while b"\r\n" not in pending:
                if len(pending) >= 512 or budget == 0:
                    raise RuntimeError("fixture SMTP reply exceeds the byte limit")
                client.settimeout(remaining())
                chunk = client.recv(min(512, budget))
                if not chunk:
                    raise RuntimeError(f"fixture SMTP closed before {stage}")
                pending += chunk
                budget -= len(chunk)
            line, pending = pending.split(b"\r\n", 1)
            reply = re.fullmatch(rb"([2-5][0-9]{2})(?:([- ])([^\r\n]*))?", line)
            if reply is None or len(line) > 510:
                raise RuntimeError("invalid fixture SMTP reply line")
            code = int(reply[1])
            if code != expected:
                raise RuntimeError(f"fixture SMTP {stage} expected {expected}, got {code}")
            lines.append(reply[3] or b"")
            if reply[2] != b"-":
                return code, lines
        raise RuntimeError("fixture SMTP reply exceeds the line limit")

    def ehlo(client):
        client.settimeout(remaining())
        client.sendall(b"EHLO probe.test\r\n")
        code, lines = read_reply(client, 250, "EHLO")
        capabilities = {line.split(None, 1)[0].upper() for line in lines[1:] if line.strip()}
        return code, b"STARTTLS" in capabilities

    implicit = case["wire_stream"] == "smtp-implicit-tls"
    wrong_name = case["wire_stream"] == "smtp-starttls-wrong-name"
    raw = {}
    with socket.create_connection(("127.0.0.1", port), timeout=remaining()) as transport:
        if not implicit:
            greeting, _ = read_reply(transport, 220, "greeting")
            ehlo_code, advertised = ehlo(transport)
            if not advertised:
                raise RuntimeError("fixture SMTP EHLO did not advertise STARTTLS")
            transport.settimeout(remaining())
            transport.sendall(b"STARTTLS\r\n")
            upgrade, _ = read_reply(transport, 220, "STARTTLS")
            if pending:
                raise RuntimeError("unexpected plaintext after fixture SMTP STARTTLS acceptance")
            raw.update(greeting_code=greeting, ehlo_code=ehlo_code, starttls_advertised=advertised,
                       upgrade_code=upgrade)
        context = ssl.create_default_context(cafile=case["tls_ca_file"])
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        transport.settimeout(remaining())
        try:
            client = context.wrap_socket(transport, server_hostname=case["tls_server_name"])
        except ssl.SSLCertVerificationError as error:
            if not wrong_name or error.verify_code != 62:
                raise
            raw.update(tls_verify_code=error.verify_code, post_tls_commands=0)
            return normalize(raw, case), [], raw
        with client:
            if wrong_name:
                raise RuntimeError("fixture SMTP unexpectedly accepted the wrong TLS name")
            if implicit:
                raw["greeting_code"], _ = read_reply(client, 220, "TLS greeting")
            tls_ehlo, tls_advertised = ehlo(client)
            raw.update(tls_version=client.version(), tls_ehlo_code=tls_ehlo,
                       tls_starttls_advertised=tls_advertised)
    return normalize(raw, case), [], raw


def observe(port, case, engine="cauce"):
    if case.get("wire_stream") in SMTP_EXPECTED:
        return observe_smtp_tls(port, case)
    if case.get("wire_stream") == "tls":
        return observe_stream_tls(case.get("connect_ports", {}).get(engine, port), case)
    if case.get("wire_stream") == "udp":
        packets, timeout = udp_stimulus(case)
        port = case.get("connect_ports", {}).get(engine, port)
        deadline = time.monotonic() + timeout
        silence_ms = case.get("silence_ms")
        reply_count = len(case["expected_datagrams_base64"]) if len(packets) == 1 else 1
        responses = []

        def remaining():
            budget = deadline - time.monotonic()
            if budget <= 0:
                raise TimeoutError("fixture UDP deadline expired")
            return budget

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.connect(("127.0.0.1", port))
            for packet in packets:
                client.settimeout(remaining())
                client.send(packet)
                for _ in range(max(1, reply_count)):
                    budget = remaining()
                    if silence_ms is not None and budget < silence_ms / 1000:
                        raise TimeoutError("fixture UDP deadline cannot cover the silence window")
                    client.settimeout(budget if silence_ms is None else silence_ms / 1000)
                    try:
                        result = client.recv(UDP_MAX_DATAGRAM_BYTES + 1)
                    except TimeoutError:
                        if silence_ms is not None:
                            raw = {"datagrams_base64": [], "silence_ms": silence_ms}
                        elif responses:
                            raw = {"datagrams_base64": responses, "timed_out": True}
                        else:
                            raise
                        return normalize(raw, case), [], raw
                    if len(result) > UDP_MAX_DATAGRAM_BYTES:
                        raise RuntimeError("fixture UDP datagram exceeds the size limit")
                    responses.append(base64.b64encode(result).decode())
        raw = {"datagrams_base64": responses}
        return normalize(raw, case), [], raw
    if case.get("wire_stream") == "tcp":
        port = case.get("connect_ports", {}).get(engine, port)
        with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
            if stimulus := case.get("send_base64"):
                client.sendall(base64.b64decode(stimulus, validate=True))
                client.shutdown(socket.SHUT_WR)
            body = bytearray()
            while chunk := client.recv(65536):
                body.extend(chunk)
                if len(body) > 1024 * 1024:
                    raise RuntimeError("fixture Stream response exceeds 1 MiB")
        raw = {"body_base64": base64.b64encode(body).decode(), "eof": True}
        return normalize(raw, case), [], raw
    if case.get("wire_h2"):
        return observe_h2(port, case)
    if unix_socket := case.get("unix_socket"):
        class UnixHTTPConnection(http.client.HTTPConnection):
            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.settimeout(self.timeout)
                self.sock.connect(unix_socket[engine])

        conn = UnixHTTPConnection("localhost", timeout=3)
    else:
        conn = http.client.HTTPConnection(case.get("connect_host", "127.0.0.1"), port, timeout=3)
    if case.get("wire_http1_trailers"):
        class ObserveTrailers(http.client.HTTPResponse):
            trailers = ()

            def _read_and_discard_trailer(self):
                self.trailers = http.client.parse_headers(self.fp).items()

        conn.response_class = ObserveTrailers
    try:
        conn.request(case.get("method", "GET"), case["target"], body=case.get("request_body"),
                     headers={"Host": case.get("host", "compat.test"), **case.get("request_headers", {})})
        result = conn.getresponse()
        truncated = False
        try:
            body = result.read(1024 * 1024 + 1)
        except http.client.IncompleteRead as error:
            if "truncated" not in case:
                raise
            body, truncated = error.partial, True
        if "truncated" in case and result.length:
            truncated = True
        if len(body) > 1024 * 1024:
            raise RuntimeError("fixture response exceeds 1 MiB")
        headers = {}
        for name, value in result.getheaders():
            headers.setdefault(name.lower(), []).append(value)
        observation = {"status": result.status,
                       "headers": {name: headers.get(name, []) for name in case.get("headers", ())}}
        if case.get("compare_body", True):
            observation["body_base64"] = base64.b64encode(body).decode()
        raw = {"status": result.status, "headers": result.getheaders(),
               "body_base64": base64.b64encode(body).decode()}
        if "truncated" in case:
            observation["truncated"] = raw["truncated"] = truncated
        if case.get("wire_http1_trailers"):
            raw["trailers"] = result.trailers
            observation = normalize(raw, case)
        return observation, sorted(set(headers) - observation["headers"].keys()), raw
    finally:
        conn.close()


def run_module(module, nginx, cauce, folder, proof=None, interaction=None, *, module_interaction=False):
    cauce_port, nginx_port, admin = available_ports(3)
    config = tomllib.loads((ROOT / "examples/cauce.toml").read_text())
    config.update(listen=f"127.0.0.1:{cauce_port}", admin=f"127.0.0.1:{admin}", upstreams=[], routes=[])
    config["logs"]["enabled"] = False
    with ExitStack() as resources:
        factory = (fixtures.PROOF_FIXTURES[proof["fixture"]] if proof else
                   fixtures.MODULES[interaction or module])
        reference, cases, rejected, *reload = factory(config, nginx_port, resources, folder)
        if proof:
            validate_matrix(proof, cases, rejected, reload, module_interaction=module_interaction)
        folders = {key: folder / key for key in ("nginx", "cauce")}
        for runtime in folders.values():
            runtime.mkdir(parents=True)
        (folders["nginx"] / "logs").mkdir()
        nginx_config = folders["nginx"] / "nginx.conf"
        process_mode = "master_process on;\nworker_processes 1;\n" if reload else "master_process off;\n"
        nginx_prologue = process_mode + "daemon off;\nerror_log stderr;\npid nginx.pid;\nevents { worker_connections 64; }\n"
        if module.startswith("ngx_stream_"):
            nginx_prologue += "stream {\n"
        elif module.startswith("ngx_mail_"):
            nginx_prologue += "mail {\n"
        else:
            nginx_prologue += ("http { access_log off;\n"
                               "client_body_temp_path client_body; proxy_temp_path proxy;\n"
                               "fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi;\n")
        cauce_config = folders["cauce"] / "cauce.yaml"
        def configurations(reference, proxy):
            return {"nginx": nginx_prologue + reference + "\n}\n",
                    "cauce": json.dumps({"version": 1, "proxy": proxy}, indent=2) + "\n"}

        initial = configurations(reference, config)
        nginx_config.write_text(initial["nginx"])
        cauce_config.write_text(initial["cauce"])
        rejection_results = []
        rejected_inputs = {}
        for case in rejected:
            invalid_cauce = folders["cauce"] / "invalid.yaml"
            invalid = json.dumps({"version": 1, "proxy": {
                **config, "routes": case["routes"], **case.get("proxy_edits", {})}})
            if field := case.get("duplicate_cauce"):
                item = json.dumps({field: case["routes"][0][field]})[1:-1]
                invalid = invalid.replace(item, item + ", " + item, 1)
            invalid_cauce.write_text(invalid)
            commands = {"cauce": [cauce, "check", invalid_cauce]}
            rejected_configurations = {"cauce": invalid}
            if "reference" in case:
                invalid_nginx = folders["nginx"] / "invalid.conf"
                rejected_configurations["nginx"] = nginx_prologue + case["reference"] + "\n}\n"
                invalid_nginx.write_text(rejected_configurations["nginx"])
                commands["nginx"] = [nginx, "-t", "-p", str(folders["nginx"]) + "/", "-c", "invalid.conf"]
            rejected_inputs[case["name"]] = rejected_configurations.copy()
            outputs = {}
            for key, command in commands.items():
                probe = subprocess.run(command, cwd=folders[key], capture_output=True, text=True, timeout=5)
                outputs[key] = {"exit_status": probe.returncode,
                                "expected_diagnostic": case["error"][key] in probe.stderr,
                                "stderr": probe.stderr, "stdout": probe.stdout}
            passed = all(item["exit_status"] != 0 and item["expected_diagnostic"] for item in outputs.values())
            rejection_results.append({"case": case["name"], "observations": outputs, "passed": passed,
                                      "input": case,
                                      "configurations": rejected_configurations,
                                      "reason": "expected rejection" if passed else "unexpected configuration verdict"})
        with ExitStack() as children:
            runs = {
                "nginx": children.enter_context(launch(nginx, ["-p", str(folders["nginx"]) + "/",
                                                                 "-c", "nginx.conf"], nginx_port, folders["nginx"])),
                "cauce": children.enter_context(launch(cauce, [cauce_config], cauce_port, folders["cauce"])),
            }
            before = {key: resource_sample(value[0]) for key, value in runs.items()}
            results = []
            updated = configurations(*reload[0]) if reload else None
            for case in cases:
                if delay := case.get("delay_before_ms"):
                    if type(delay) is not int or not 0 < delay <= 5000:
                        raise ValueError("invalid fixture delay")
                    time.sleep(delay / 1000)
                if case.get("after_reload") and not any(item.get("input", {}).get("after_reload") for item in results):
                    for key, path in (("nginx", nginx_config), ("cauce", cauce_config)):
                        candidate = path.with_suffix(".candidate")
                        candidate.write_text(updated[key])
                        candidate.replace(path)
                        runs[key][0].send_signal(signal.SIGHUP)
                deadline = time.monotonic() + (4 if case.get("after_reload") else 0)
                transient_errors = []
                while True:
                    engine = "nginx"
                    try:
                        left, ignored_left, left_raw = observe(nginx_port, case, engine)
                        engine = "cauce"
                        right, ignored_right, right_raw = observe(cauce_port, case, engine)
                    except (OSError, subprocess.CalledProcessError) as error:
                        if time.monotonic() >= deadline:
                            raise RuntimeError(f"{engine} failed to observe {case['name']}: {error}") from error
                        transient_errors.append(str(error))
                    else:
                        if (differential_match(case, left, right)
                                and raw_headers_match(case, {"nginx": left_raw, "cauce": right_raw})) or time.monotonic() >= deadline:
                            break
                    time.sleep(0.03)
                passed = differential_match(case, left, right) and raw_headers_match(case, {"nginx": left_raw, "cauce": right_raw})
                results.append({"case": case["name"], "target": case["target"],
                                "input": case, "raw": {"nginx": left_raw, "cauce": right_raw},
                                "transient_errors": transient_errors,
                                "passed": passed, "reason": "observables match" if passed else "observables differ",
                                "nginx": left, "cauce": right,
                                "uncompared_headers": sorted(set(ignored_left + ignored_right)),
                                "compared_body": case.get("compare_body", True)})
            after = {key: resource_sample(value[0]) for key, value in runs.items()}
        result = {"module": module, "cases": results, "configuration_rejections": rejection_results,
                  "configurations": {"initial": initial, "reload": updated},
                  "resources_before": before, "resources_after": after,
                  "lifecycle": {key: value[1] for key, value in runs.items()}}
        if proof:
            (folder / "observations.json").write_text(json.dumps(result, indent=2) + "\n")
            validate_execution(result, cases, rejected, rejected_inputs)
        return result


def passes(result):
    return bool(result.get("cases")) and all(case["passed"] for case in
        result["cases"] + result["configuration_rejections"]) and all(
        side["started"] and side["exit_status"] == 0 and not side["forced_kill"]
        for side in result["lifecycle"].values())


def build_version(nginx):
    check = subprocess.run([nginx, "-V"], capture_output=True, text=True, check=True, timeout=5, cwd=ROOT)
    build = (check.stdout + check.stderr).strip()
    if f"nginx version: nginx/{REFERENCE_VERSION}" not in build.splitlines():
        raise ValueError(f"the differential runner requires NGINX OSS {REFERENCE_VERSION}")
    return build


def registration_proof(registration, artifacts, work, qualification):
    proof = manifest(registration)
    contract = proof["contract"]
    if not contract or proof["context"] != contract["context"] or proof["module"] != contract["module"]:
        raise ValueError("registration contract is missing or does not match the source inventory")
    nginx, reference = artifacts["nginx"]
    cauce, runtime = artifacts["cauce"]
    verify_artifact(nginx, reference)
    verify_artifact(cauce, runtime)
    if build_version(nginx) != reference["build_identity"]:
        raise ValueError("reference build identity mismatch")
    if runtime["profile"] not in contract["applicability"]["profiles"]:
        raise ValueError("Cauce build profile is outside the proof scope")
    result = run_module(proof["module"], nginx, cauce, work, contract)
    verify_artifact(nginx, reference)
    verify_artifact(cauce, runtime)
    passed = passes(result)
    return {
        "kind": "registration", "registration": registration, "passed": passed,
        "qualified": qualification and passed and not contract["open_obligations"],
        "contract_sha256": object_digest(contract), "applicability": contract["applicability"],
        "normalization_scope": contract["excluded_comparisons"],
        "open_obligations": contract["open_obligations"], "observations": result,
    }


def run_suite(args):
    args.work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nginx-differential-", dir=args.work) as tmp:
        folder = Path(tmp)
        if args.registration:
            records = {name: (getattr(args, name).resolve(), json.loads(getattr(args, name + "_manifest").read_text()))
                       for name in ("nginx", "cauce")}
            verify_artifact(*records["cauce"], revision=args.source)
            return registration_proof(args.registration, records, folder, False)
        nginx, cauce = args.nginx.resolve(), args.cauce.resolve()
        version = build_version(nginx)
        modules = []
        for module in args.module or sorted(fixtures.MODULES):
            try:
                modules.append(run_module(module, nginx, cauce, folder / module))
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                modules.append({"module": module, "fixture_error": str(error), "cases": []})
    return {"kind": "module-diagnostics", "passed": all(map(passes, modules)), "qualified": False,
            "nginx_version": version, "nginx_sha256": digest(nginx),
            "cauce_sha256": digest(cauce), "modules": modules}


def release_dashboard(revision, results, module_results, rows):
    # Entries originate from registration_proof within this invocation.
    known = {row["task_id"]: row for row in rows if row["reference"] == "oss" and row["kind"] == "directive"}
    if len(known) != 754 or len({result["registration"] for result in results}) != len(results):
        raise ValueError("unexpected live qualification identities")
    outcomes = {}
    modules = {}
    for result in results:
        ident = result["registration"]
        name = known[ident]["module"]
        status = ("qualified" if result["qualified"] else "tested_scope" if result["passed"] else "failed")
        modules.setdefault(name, Counter())[status] += 1
        outcomes[ident] = {"status": status, "contract_sha256": result["contract_sha256"],
                           "applicability": result["applicability"], "open_obligations": result["open_obligations"]}
    qualified = sum(entry["status"] == "qualified" for entry in outcomes.values())
    return {"revision": revision, "denominator": len(known), "executed": len(outcomes),
            "current_release_qualified": qualified, "unassessed_this_run": len(known) - len(outcomes),
            "status": "current" if git("rev-parse", "HEAD") == revision and not git("status", "--porcelain") else "historical",
            "authority": "controlled live execution",
            "by_module": modules, "registration_outcomes": outcomes,
            "module_qualification": module_results}


def portable_evidence(report, folder):
    # Keep compared on-wire fields and the exact fixture inputs. Only portable,
    # synthetic parts of diagnostics are exported. Full logs stay in work/.
    def clean(value):
        if isinstance(value, dict):
            return {clean(key): clean(item) for key, item in value.items() if key != "environment"}
        if isinstance(value, list):
            return [clean(item) for item in value]
        if isinstance(value, str):
            value = value.replace(str(folder), "<fixture>").replace(str(ROOT), "<checkout>")
            return re.sub(r"/(?:Users|home)/[^/ \n]+", "<home>", value)
        return value

    def section(observed):
        requests = []
        for row in observed["cases"]:
            spec = row["input"]
            selected = set(spec.get("headers", []))
            # Preserve base64 data only when the reviewed test compares it.
            raw = {name: {"status": wire["status"],
                          "headers": [[key, value] for key, value in wire["headers"]
                                      if key.lower() in selected | spec.get("expected_raw_headers", {}).get(name, {}).keys()],
                          "body_base64": wire["body_base64"] if spec.get("compare_body", True) else ""}
                   for name, wire in row["raw"].items()}
            if "trailers" in spec:
                for name, wire in row["raw"].items():
                    raw[name]["trailers"] = [[key, value] for key, value in wire["trailers"]
                                              if key.lower() in spec["trailers"]]
            if "truncated" in spec:
                for name, wire in row["raw"].items():
                    raw[name]["truncated"] = wire["truncated"]
            requests.append({"case": row["case"], "stimulus": spec, "raw": raw, "passed": row["passed"]})
        rejections = []
        for row in observed["configuration_rejections"]:
            rejections.append({"case": row["case"], "configurations": row["configurations"],
                               "asserted_fragments": row["input"]["error"],
                               "observations": {
                                   engine: {"exit_status": side["exit_status"],
                                            "expected_diagnostic": side["expected_diagnostic"]}
                                   for engine, side in row["observations"].items()}, "passed": row["passed"]})
        return {"requests": requests, "rejections": rejections, "configurations": observed["configurations"],
                "lifecycle": observed["lifecycle"]}

    bundle = {key: report[key] for key in ("revision", "harness_inputs", "artifacts", "release_dashboard")}
    if "harness_tools" in report:
        bundle["harness_tools"] = report["harness_tools"]
    bundle["kind"] = "portable-observations"
    bundle["schema_version"] = 1
    bundle["authority"] = "Review only. A new controlled invocation determines qualification."
    bundle["observations"] = {row["registration"]: section(row["observations"])
                              for row in report["registrations"] if "observations" in row}
    bundle["module_interactions"] = {
        name: {"contract_sha256": entry["contract_sha256"],
               "observations": section(entry["observations"])}
        for name, entry in report["module_interactions"].items() if "observations" in entry
    }
    target = folder / "qualification-bundle.json"
    target.write_text(json.dumps(clean(bundle), sort_keys=True, separators=(",", ":")) + "\n")
    (folder / "qualification-bundle.sha256").write_text(f"{digest(target)}  {target.name}\n")


def qualify(args, contracts):
    rows = [json.loads(line) for line in REGISTRY.read_text().splitlines()]
    selected_modules = args.module or ([] if args.registration else list(contracts["modules"]))
    if len(set(selected_modules)) != len(selected_modules):
        raise ValueError("module selected more than once")
    module_registrations = {}
    for name in selected_modules:
        module = contracts["modules"][name]
        applicable = {row["task_id"] for row in rows if row["reference"] == "oss"
                      and row["kind"] == "directive" and row["module"] == name}
        if not applicable or sorted(applicable) != sorted(module["registrations"]):
            raise ValueError("module contract must enumerate every registration in the fixed inventory")
        interaction = module.get("interaction_contract")
        if not interaction or interaction["fixture"] in {
            contracts["registrations"][ident]["fixture"] for ident in applicable
        }:
            raise ValueError("module qualification requires a separate reviewed interaction fixture")
        module_registrations[name] = applicable
    registrations = args.registration or sorted(
        set().union(*module_registrations.values()) if args.module else contracts["registrations"]
    )
    args.work.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="qualify-", dir=args.work))
    artifacts = qualify_builds(args, folder)
    results = []
    for index, registration in enumerate(registrations):
        try:
            results.append(registration_proof(registration, artifacts, folder / f"registration-{index}", True))
        except (ValueError, OSError, RuntimeError, http.client.HTTPException, subprocess.SubprocessError) as error:
            spec = contracts["registrations"][registration]
            results.append({"registration": registration, "passed": False, "qualified": False,
                            "contract_sha256": object_digest(spec), "applicability": spec["applicability"],
                            "open_obligations": spec["open_obligations"], "failure": str(error)})
    interactions = {}
    for name, applicable in module_registrations.items():
        spec = contracts["modules"][name]["interaction_contract"]
        aggregate = {"kind": "module-interaction", "contract_sha256": object_digest(spec),
                     "passed": False, "qualified": False, "open_obligations": spec["open_obligations"]}
        try:
            interaction = run_module(name, artifacts["nginx"][0], artifacts["cauce"][0],
                                     folder / ("interaction-" + name), spec, module_interaction=True)
            aggregate.update(passed=passes(interaction), observations=interaction)
        except (ValueError, OSError, RuntimeError, http.client.HTTPException, subprocess.SubprocessError) as error:
            aggregate["failure"] = str(error)
        relevant = [row for row in results if row["registration"] in applicable]
        aggregate["qualified"] = (aggregate_module(applicable, relevant, aggregate)
                                  and not spec["open_obligations"])
        interactions[name] = aggregate
    identity_paths = ["scripts/nginx-compatibility.py", "scripts/compatibility_artifacts.py",
                      "scripts/compatibility_proofs.py", "scripts/compatibility_blockers.py",
                      "tests/compatibility/fixtures.py",
                      "tests/tls_gateway.py", "tests/integration.py", "tests/application/test_application.py",
                      "tests/stream/interop.py", "tests/compatibility/socket_keepalive.py",
                      "tests/compatibility/upstream_visibility.py",
                      "tests/compatibility/cache_revalidation.py",
                      "tests/compatibility/memcached.py",
                      "tests/compatibility/stream_return.py",
                      "tests/compatibility/stream_access.py",
                      "tests/compatibility/stream_udp.py",
                      "tests/compatibility/stream_tls_alpn.py",
                      "tests/compatibility/mail_starttls.py",
                      "tests/compatibility/h2_keepalive_origin.mjs",
                      "compatibility/verification-manifests.json", "compatibility/nginx-gap-backlog.jsonl",
                      "examples/cauce.toml"]
    harness = harness_identity(args.source, identity_paths)
    report = {"schema_version": 1, "kind": "live-qualification", "revision": args.source,
              "harness_inputs": harness,
              "artifacts": {name: record for name, (_, record) in artifacts.items()},
              "registrations": results, "module_interactions": interactions,
              "passed": all(r["passed"] for r in results)
              and all(entry["passed"] for entry in interactions.values())}
    module_results = {name: {
        "qualified": entry["qualified"], "interaction_passed": entry["passed"],
        "interaction_contract_sha256": entry["contract_sha256"],
        "open_obligations": entry["open_obligations"],
        "covered_registrations": sorted(module_registrations[name]),
    } for name, entry in interactions.items()}
    if any(case["input"].get("wire_h2") for result in results
           for case in result.get("observations", {}).get("cases", [])):
        node = Path(shutil.which("node")).resolve(strict=True)
        report["harness_tools"] = {"node": {
            "version": subprocess.check_output([node, "--version"], text=True).strip(),
            "sha256": digest(node),
        }}
    report["release_dashboard"] = release_dashboard(args.source, results, module_results, rows)
    portable_evidence(report, folder)
    (folder / "release-dashboard.json").write_text(json.dumps(report["release_dashboard"], indent=2, sort_keys=True) + "\n")
    (folder / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return {**report, "evidence_directory": str(folder)}


def reference_flags(parser):
    for name in ("pcre", "openssl", "xslt", "gd", "geoip"):
        parser.add_argument(f"--{name}-prefix", type=Path)
    parser.add_argument("--reference-variant", choices=("minimal", "extended"), default="minimal")
    for name in ("system-xslt", "http3", "perl", "additional-platform-modules"):
        parser.add_argument(f"--{name}", action="store_true")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("audit")
    for name in ("tarball", "njs-tarball", "acme-tarball"):
        audit.add_argument("--" + name, required=True, type=Path)
    output = commands.add_parser("report")
    output.add_argument("--format", choices=["json"], default="json")
    plan = commands.add_parser("manifest")
    plan.add_argument("registration")
    task = commands.add_parser("queue")
    task.add_argument("--module")
    commands.add_parser("targeted-queue")
    migration = commands.add_parser("migration-view")
    migration.add_argument("--dashboard", type=Path, required=True)
    contracts = json.loads(MANIFEST.read_text())
    compare = commands.add_parser("test")
    compare.add_argument("--module", choices=sorted(fixtures.MODULES), action="append")
    compare.add_argument("--registration", choices=sorted(contracts["registrations"]))
    compare.add_argument("--source")
    compare.add_argument("--nginx", required=True, type=Path)
    compare.add_argument("--cauce", required=True, type=Path)
    for engine in ("nginx", "cauce"):
        compare.add_argument(f"--{engine}-manifest", type=Path)
    compare.add_argument("--work", type=local_output, default=ROOT / "work/compatibility")
    release = commands.add_parser("qualify")
    scope = release.add_mutually_exclusive_group()
    scope.add_argument("--registration", action="append", choices=sorted(contracts["registrations"]))
    scope.add_argument("--module", action="append", choices=sorted(contracts["modules"]))
    release.add_argument("--profile", choices=PROFILES, default="full")
    release.add_argument("--jobs", type=int, choices=range(1, 9), default=2)
    reference_flags(release)
    for name in ("cargo", "rustc", "cargo-home", "tarball"):
        release.add_argument("--" + name, required=True, type=Path)
    release.add_argument("--source", required=True)
    release.add_argument("--work", type=local_output, default=ROOT / "work/compatibility")
    reference = commands.add_parser("reference-build")
    reference_flags(reference)
    reference.add_argument("--tarball", type=Path, required=True)
    reference.add_argument("--work", type=local_output, required=True)
    reference.add_argument("--jobs", type=int, choices=range(1, 9), default=2)
    args = cli.parse_args()
    if args.command == "test":
        if args.registration:
            if args.module or not (args.source and args.cauce_manifest and args.nginx_manifest):
                cli.error("registration diagnostics require source, both artifact manifests and no module override")
        elif args.source or args.cauce_manifest or args.nginx_manifest:
            cli.error("module diagnostics do not assign source or qualification status")
    if args.command == "audit":
        archive_args = ["--tarball", args.tarball.resolve(), "--njs-tarball", args.njs_tarball.resolve(),
                        "--acme-tarball", args.acme_tarball.resolve()]
        for script in ("nginx-inventory.py", "nginx-gap-audit.py"):
            status = subprocess.run([sys.executable, "-IB", ROOT / "scripts" / script, "--check", *archive_args],
                                    cwd=ROOT, check=False).returncode
            if status:
                return status
        if reviewed_scalars():
            return subprocess.run([sys.executable, "-IB", ROOT / "scripts/nginx-semantic-contracts.py",
                                   "--check", "--tarball", args.tarball.resolve()], cwd=ROOT, check=False).returncode
        return 0
    if args.command == "queue":
        tasks = queue(json.loads(line) for line in REGISTRY.read_text().splitlines())
        for item in sorted(tasks, key=lambda item: (item["priority"], item["module"], item["directive"])):
            if args.module is None or args.module == item["module"]:
                print(json.dumps(item, sort_keys=True))
        return 0
    if args.command == "manifest":
        print(json.dumps(manifest(args.registration), indent=2, sort_keys=True))
        return 0
    if args.command == "targeted-queue":
        rows = [json.loads(line) for line in REGISTRY.read_text().splitlines()]
        print(json.dumps(targeted_queue(contracts, rows), indent=2, sort_keys=True))
        return 0
    if args.command == "migration-view":
        dashboard = json.loads(args.dashboard.read_text())
        print(json.dumps(migration_view(contracts, dashboard), indent=2, sort_keys=True))
        return 0
    try:
        if args.command == "test":
            result = run_suite(args)
        elif args.command == "reference-build":
            args.work.mkdir(parents=True, exist_ok=False)
            executable, record = build_reference(args, args.work)
            result = {"executable": str(executable), "artifact": record}
        elif args.command == "qualify":
            result = qualify(args, contracts)
        else:
            result = report()
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        cli.exit(1, f"{error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(not result.get("passed", True))


if __name__ == "__main__":
    sys.exit(main())
