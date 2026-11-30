#!/usr/bin/env python3
"""Derive narrowly reviewed scalar contracts from the pinned NGINX source."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = runpy.run_path(str(ROOT / "scripts/nginx-inventory.py"))
REGISTRY = ROOT / "compatibility/nginx-gap-backlog.jsonl"
TEMPLATES = ROOT / "compatibility/contract-templates.json"
OUTPUT = ROOT / "compatibility/reviewed-scalar-contracts.jsonl"
OFFSET = re.compile(r"offsetof\((\w+),\s*(\w+(?:\.\w+)*)\)")


def reviewed_contract(row, body, families):
    command = row["registration"]
    if row["module_type"] != "NGX_HTTP_MODULE" or command.get("post") != "NULL":
        return None
    if not set(row["context"]) <= {"NGX_HTTP_MAIN_CONF", "NGX_HTTP_SRV_CONF", "NGX_HTTP_LOC_CONF", "NGX_HTTP_LIF_CONF"}:
        return None
    offset = OFFSET.fullmatch(command["field_offset"])
    if not offset or not offset[1].endswith("_loc_conf_t"):
        return None
    field = offset[2]
    family = next(((name, values) for name, values in families.items() if command["setter"] in values["setters"]), None)
    if not family:
        return None
    name, template = family
    expected_flag = "NGX_CONF_FLAG" if name == "boolean" else "NGX_CONF_TAKE1"
    if expected_flag not in row["parser_flags"]:
        return None
    # Exact field on both sides of one standard merge macro. Require a
    # literal default. Cross-policy and platform-derived defaults stay open.
    merges = re.compile(r"ngx_conf_merge_(" + "|".join(template["merge"]) + r")\(\s*"
                        r"(\w+)->" + re.escape(field) + r",\s*(\w+)->" + re.escape(field)
                        + r',\s*("(?:[^"\\]|\\.)*"|[0-9]+)\s*\);')
    matches = [match for match in merges.finditer(body) if match[2] != match[3]]
    if len(matches) != 1:
        return None
    merge = matches[0]
    default = merge[4]
    matrix = []
    for name_of_test, sample_values, expected in (("accept", template["positive"], True),
                                                  ("reject", template["negative"], False)):
        for index, value in enumerate(sample_values):
            matrix.append({"id": f"{row['task_id']}#{name_of_test}-{index}", "directive": row["directive"],
                           "value": value, "expected_parser_acceptance": expected})
    return {
        "registration": row["task_id"], "family": name,
        "module": row["module"], "source": row["source"], "registration_line": command["line"],
        "setter_source": "src/core/ngx_conf_file.c", "setter": command["setter"],
        "fields": {"configuration_offset": command["configuration_offset"], "field_offset": command["field_offset"]},
        "contexts": row["context"], "arguments": template["grammar"],
        "default": default, "merge": "inherit the parent value if unset, else keep the local value",
        "merge_line": body.count("\n", 0, merge.start()) + 1,
        "review_scope": "parser, literal merge and default",
        "applicability": {"build": "module and source registration enabled", "allowed_contexts": row["context"]},
        "implementation_mapping": row["assessment"], "tests": matrix,
        "open_obligations": ["end-to-end observable behavior", "cross-directive interactions", "lifecycle and reload",
                             "build conditional and full boundary behavior"],
    }


def upstream_families(rows):
    patterns = {
        "request_buffering": r"request_buffering|pass_request_body",
        "response_buffering": r"buffering|buffers|buffer_size|busy_buffers_size",
        "connect_deadline": r"connect_timeout",
        "read_write_deadlines": r"read_timeout|send_timeout|socket_keepalive",
        "header_transformations": r"set_header|pass_header|hide_header|ignore_headers|param|pass_request_headers|intercept_errors|gzip_flag",
        "retry_conditions": r"next_upstream(?:_.*)?",
        "temporary_files": r"temp_path|max_temp_file_size|temp_file_write_size",
        "cache": r"cache(?:_.*)?|store(?:_access)?",
        "identity": r"pass|bind|ssl(?:_.*)?",
        "resource_limits": r"limit_rate|buffer_size|buffers|busy_buffers_size|max_temp_file_size",
    }
    groups = {}
    for name, selector in patterns.items():
        groups[name] = {}
        for protocol in ("proxy", "fastcgi", "uwsgi", "scgi", "grpc", "memcached"):
            module = f"ngx_http_{protocol}_module"
            groups[name][protocol] = [
                {"registration": row["task_id"], "source": row["source"], "line": row["registration"]["line"],
                 "setter": row["registration"]["setter"], "field_offset": row["registration"].get("field_offset"),
                 "contexts": row["context"]}
                for row in rows if row["module"] == module
                and re.fullmatch(selector, row["directive"].removeprefix(protocol + "_"))
            ]
    return {
        "reference": "NGINX OSS 1.30.8",
        "scope": "Source commands grouped by candidate shared policy. The setter, effective default, adapter state and observable behavior require registration-specific review.",
        "cauce_adapters": {"http1_and_http2": "src/pool.rs, src/proxy.rs",
                           "grpc": "src/proxy.rs, src/transport.rs", "fastcgi_uwsgi_scgi": "src/application/mod.rs",
                           "compiled_policy": "src/upstream_policy.rs",
                           "response_visibility": "src/headers.rs:UpstreamVisibility",
                           "cache_revalidation": "src/cache.rs:Fill::conditional",
                           "shared_buffering": "src/upstream_buffer.rs",
                           "acquisition_failover": "src/resilience.rs"},
        "families": groups,
    }


def probe_parsers(nginx, contracts, work):
    nginx = nginx.resolve(strict=True)
    prefix = (ROOT / "work").resolve()
    if prefix not in work.resolve().parents:
        raise ValueError("parser fixtures must be under Cauce work/")
    version = subprocess.run([nginx, "-V"], capture_output=True, text=True, timeout=5, check=True)
    identity = (version.stdout + version.stderr).strip()
    if f"nginx version: nginx/{INVENTORY['VERSION']}" not in identity.splitlines():
        raise ValueError("parser fixtures require the pinned NGINX release")
    work.mkdir(parents=True, exist_ok=True)
    cases = []
    outer = ("pid nginx.pid; error_log stderr; events { worker_connections 32; } "
             "http { access_log off; client_body_temp_path client; proxy_temp_path proxy; "
             "fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi; ")
    server = "server { listen 127.0.0.1:9876; "
    with tempfile.TemporaryDirectory(prefix="scalar-parsers-", dir=work) as folder:
        path = Path(folder) / "fixture.conf"
        for contract in contracts:
            scope = next(context for context in ("NGX_HTTP_LOC_CONF", "NGX_HTTP_SRV_CONF",
                                                "NGX_HTTP_MAIN_CONF", "NGX_HTTP_LIF_CONF")
                         if context in contract["contexts"])
            for case in contract["tests"]:
                declaration = f"{case['directive']} {case['value']};"
                scoped = {
                    "NGX_HTTP_LOC_CONF": server + "location / { " + declaration + " } }",
                    "NGX_HTTP_SRV_CONF": server + declaration + " }",
                    "NGX_HTTP_MAIN_CONF": declaration + server + " }",
                    "NGX_HTTP_LIF_CONF": server + "location / { if ($request_method = GET) { "
                                              + declaration + " } } }",
                }[scope]
                text = outer + scoped + " }\n"
                path.write_text(text)
                actual = subprocess.run([nginx, "-e", "stderr", "-p", folder + "/", "-t", "-c", path.name],
                                        cwd=folder, capture_output=True, text=True, timeout=5)
                diagnostic = actual.stderr
                if f'unknown directive "{case["directive"]}"' in diagnostic:
                    result = "module_unavailable"
                elif (actual.returncode == 0) == case["expected_parser_acceptance"]:
                    expected_rejection = not case["expected_parser_acceptance"]
                    result = ("confirmed" if not expected_rejection or case["directive"] in diagnostic
                              else "unexpected_verdict")
                else:
                    result = "unexpected_verdict"
                cases.append({"registration": contract["registration"], "family": contract["family"], "scope": scope,
                              **case, "status": result, "exit_status": actual.returncode,
                              "configuration": text, "stderr": diagnostic})
    return {"scope": "reference parser diagnostics", "reference_build": identity,
            "nginx_executable_sha256": INVENTORY["hashlib"].sha256(nginx.read_bytes()).hexdigest(),
            "counts": Counter(case["status"] for case in cases), "cases": cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tarball", required=True, type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--probe-nginx", type=Path)
    parser.add_argument("--family", choices=("boolean", "bytes", "duration", "integer", "string"))
    parser.add_argument("--work", type=Path, default=ROOT / "work/compatibility-parsers")
    args = parser.parse_args()
    families = json.loads(TEMPLATES.read_text())["families"]
    raw = args.tarball.read_bytes()
    contracts = []
    rows = [row for row in map(json.loads, REGISTRY.read_text().splitlines())
            if row["reference"] == "oss" and row["kind"] == "directive"]
    with INVENTORY["checked_archive"](raw, INVENTORY["SHA256"]) as archive:
        sources = {}
        for row in rows:
            source = row["source"]
            if source not in sources:
                full = f"nginx-{INVENTORY['VERSION']}/{source}"
                # Keep newlines for source line, discard comments to avoid
                # treating commented-out merge expressions as evidence.
                body = archive.extractfile(full).read().decode()
                sources[source] = INVENTORY["COMMENTS"].sub(lambda m: re.sub(r"[^\n]", " ", m[0]), body)
            if contract := reviewed_contract(row, sources[source], families):
                contracts.append(contract)
    rendered = "".join(json.dumps(entry, sort_keys=True) + "\n" for entry in contracts)
    if args.check:
        if OUTPUT.read_text() != rendered:
            parser.exit(1, "Scalar semantic contracts drift\n")
    else:
        OUTPUT.write_text(rendered)
    policy = OUTPUT.with_name("upstream-policy-families.json")
    inventory = json.dumps(upstream_families(rows), indent=2) + "\n"
    if args.check:
        if policy.read_text() != inventory:
            parser.exit(1, "Upstream source groups drift\n")
    else:
        policy.write_text(inventory)
    if args.probe_nginx:
        selected = [entry for entry in contracts if args.family is None or entry["family"] == args.family]
        result = probe_parsers(args.probe_nginx, selected, args.work)
        print(json.dumps(result, indent=2, sort_keys=True))
        return int(result["counts"]["unexpected_verdict"] != 0)
    print(json.dumps({"reviewed_parser_and_merge": len(contracts),
                      "families": Counter(contract["family"] for contract in contracts),
                      "modules": Counter(contract["module"] for contract in contracts)}, indent=2, sort_keys=True))


if __name__ == "__main__":
    raise SystemExit(main())
