#!/usr/bin/env python3
"""Lint the operational matrix without promoting diagnostics to qualification."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "compatibility/evidence"
DIRECTORY = EVIDENCE / "linux-arm64-functional-matrix"
MATRIX = DIRECTORY / "REVALIDATION.md"
VERTICAL = EVIDENCE / "milestone-16c/beta-vertical-result.json"
IMAP_STARTTLS = VERTICAL.with_name("beta-imap-starttls-result.json")
UDP_IDLE = VERTICAL.with_name("beta-udp-idle-result.json")
UDP_TIMEOUT = "oss/src/stream/ngx_stream_proxy_module.c/ngx_stream_proxy_module/proxy_timeout/29"
BETA = EVIDENCE / "linux-arm64-full-e2e/distribution/beta-result.json"
PROFILES = {"core", "web", "network", "application", "edge", "full"}
HEADER = "| ID | Nivel | Perfiles | Obligación | Estado y alcance | Evidencia | Responsable técnico | Criterio de cierre |"
LINK = re.compile(r"\[[^\]]+\]\(([^()]+)\)")
LEVELS = {"functional", "partial", "local-release", "diagnostic", "pending-exact"}
STARTTLS = "oss/src/mail/ngx_mail_ssl_module.c/ngx_mail_ssl_module/starttls/19"
STREAM = {
    "oss/src/stream/ngx_stream_map_module.c/ngx_stream_map_module/map/0",
    "oss/src/stream/ngx_stream_access_module.c/ngx_stream_access_module/allow/0",
    "oss/src/stream/ngx_stream_access_module.c/ngx_stream_access_module/deny/1",
    "oss/src/stream/ngx_stream_return_module.c/ngx_stream_return_module/return/0",
}
MIGRATION = {
    "application-migration-preview": ("result.json", {"application"}),
    "stream-tls-alpn-preview": ("runtime-result.json", {"network", "full"}),
    "smtp-migration-preview": ("runtime-result.json", {"full"}),
}


def read(path):
    return json.loads(path.read_text())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_identity():
    beta = read(BETA)
    reference = read(DIRECTORY / "revalidation-result.json")
    source = beta["source"]["source_commit"]
    require(reference["effective_source"] == source, "beta source differs from profile baseline")
    digests = {profile: row["sha256"] for profile, row in reference["profiles"].items()
               if row["source_commit"] == source}
    digests["full"] = beta["sha256"]["cauce"]
    require(set(digests) == PROFILES, "missing beta profile identity")
    return source, digests


def check_vertical(data, tag, source, digest):
    require(data["kind"] == "beta-loopback-diagnostics" and data["qualified"] is False and data["profile"] == "full"
            and data["source_commit"] == source and data["cauce_sha256"] == digest,
            "vertical receipt has incorrect scope or identity")
    reference = read(EVIDENCE / "milestone-16c/artifact-identities.json")
    require(data["nginx_sha256"] == reference["arm64_full_reproducible_comparisons"]["nginx_sha256"],
            "vertical reference digest differs")
    if tag == "stream":
        rows = data["stream"]
        require(len(rows) == 2 and {row["engine"] for row in rows} == {"cauce", "nginx"}
                and all(row["allowed_return"] == "tier:trusted:local"
                        and row["denied_return"] == "" and row["denied_orderly_eof"] is True for row in rows),
                "Stream allow/deny observation is incomplete")
        return STREAM
    mail = data["mail"]
    require(mail["kind"] == "module-diagnostics" and mail["qualified"] is False and mail["passed"] is True
            and mail["cauce_sha256"] == digest and mail["nginx_sha256"] == data["nginx_sha256"],
            "Mail receipt has incorrect scope or identity")
    modules = mail["modules"]
    require(all(set(module["lifecycle"]) == {"cauce", "nginx"}
                and all(row["started"] is True and row["forced_kill"] is False and row["exit_status"] == 0
                        for row in module["lifecycle"].values()) for module in modules),
            "Mail fixture lifecycle is incomplete")
    cases = [case for module in modules for case in module["cases"]]
    observed = {case["case"]: case["raw"]["cauce"] for case in cases
                if case["passed"] is True and case["raw"]["cauce"] == case["raw"]["nginx"]}
    require(len(cases) == 2 and set(observed) == {
        "smtp-starttls-ehlo-transition", "smtp-starttls-wrong-name-rejected",
    }, "missing matching Mail observations")
    valid = observed["smtp-starttls-ehlo-transition"]
    invalid = observed["smtp-starttls-wrong-name-rejected"]
    require(valid["tls_version"] == "TLSv1.3" and valid["tls_ehlo_code"] == 250
            and valid["tls_starttls_advertised"] is False
            and invalid["tls_verify_code"] == 62 and invalid["post_tls_commands"] == 0
            and all(row["greeting_code"] == 220 and row["ehlo_code"] == 250
                    and row["upgrade_code"] == 220 and row["starttls_advertised"] is True for row in (valid, invalid)),
            "STARTTLS semantics differ from the scoped claim")
    return {STARTTLS}


def check_functional(row, profile):
    observation = row["observation"]
    count = row["case_count"]
    if profile == "application":
        require(set(observation) == {"scgi", "uwsgi", "memcached"} and count == len(observation)
                and all(case["executed"] is True and case["exact_body_match"] is True for case in observation.values()),
                "incomplete Application wire observations")
    elif profile == "edge":
        require(count == 1 and observation["edge_sha256"] == row["sha256"]
                and observation["verified"]["alpn"] == "h3" and observation["verified"]["status"] == 200
                and observation["wrong_name"]["rejected"] is True
                and observation["wrong_name"]["http_requests_sent"] == 0, "incomplete HTTP/3 observations")
    else:
        log = row["log"]
        require("OK" in log and sum(line.endswith(" ... ok") for line in log) == count,
                f"functional observations missing or failed for {profile}")


def evidence(link, source, digests):
    name, sep, selector = link.partition("#")
    path = (MATRIX.parent / name).resolve()
    require(path.is_relative_to(ROOT) and path.is_file(), f"evidence missing or outside checkout: {link}")
    if path.suffix == ".md":
        require(not sep, f"unsupported Markdown selector: {link}")
        return "documentation", set(), set()
    data = read(path)
    if path == DIRECTORY / "coverage-extension.json":
        require(data["source_commit"] == source and data["exact_qualification_run"] is False,
                "coverage receipt does not identify the beta diagnostic")
        if selector == "performance_diagnostic":
            row = data[selector]
            control = row["beta_control"]
            require(data["native_benchmark_run"] is False and control["control_sha256"] == digests["full"]
                    and control["runs"][0]["upstream_completed"] > 0, "missing beta control measurement")
            return "diagnostic", {"full"}, set()
        profile = selector.removeprefix("profiles/")
        require(selector == f"profiles/{profile}" and profile in PROFILES, f"invalid profile selector: {link}")
        row = data["profiles"][profile]
        require(row["profile"] == profile and row["source_commit"] == source and row["sha256"] == digests[profile]
                and row["case_count"] > 0 and row["skipped"] == 0, f"invalid functional result: {link}")
        check_functional(row, profile)
        return "functional", {profile}, set()
    if path == IMAP_STARTTLS:
        reference = read(VERTICAL.parent / "artifact-identities.json")
        require(not sep and data["kind"] == "beta-imap-starttls-diagnostic" and data["qualified"] is False
                and data["profile"] == "full" and data["source_commit"] == source
                and data["cauce_sha256"] == digests["full"]
                and data["nginx_sha256"] == reference["arm64_full_reproducible_comparisons"]["nginx_sha256"]
                and data["registration"] == STARTTLS and "OK" in data["test_log"],
                "invalid IMAP receipt or artifact identity")
        expected = {
            "localhost": {"tls_version": "TLSv1.3", "state_after": "NONAUTH",
                          "starttls_after": False, "auth_plain_after": True, "noop": "OK"},
            "other.fixture.test": {"tls_verify_code": 62, "post_tls_commands": 0},
        }
        common = {"state_before": "NONAUTH", "starttls_before": True,
                  "login_disabled_before": True, "auth_plain_before": False, "auth_requests": 0}
        want = [dict(common, **wire, engine=engine, hostname=hostname)
                for hostname, wire in expected.items() for engine in ("cauce", "nginx")]
        rows = data["observations"]
        require(len(rows) == len(want) and all(row in rows for row in want),
                "incomplete IMAP STARTTLS observations")
        return "partial", {"full"}, {STARTTLS}
    if path == UDP_IDLE:
        reference = read(VERTICAL.parent / "artifact-identities.json")
        require(not sep and data["kind"] == "beta-udp-idle-diagnostic" and data["qualified"] is False
                and data["profile"] == "full" and data["source_commit"] == source
                and data["cauce_sha256"] == digests["full"]
                and data["nginx_sha256"] == reference["arm64_full_reproducible_comparisons"]["nginx_sha256"]
                and data["registration"] == UDP_TIMEOUT and "OK" in data["test_log"],
                "invalid UDP idle receipt or artifact identity")
        observations = data["observations"]
        witnesses = {"cauce": "udp_sessions_active:1->0", "nginx": "udp timed out:2/2"}
        require(len(observations) == 2 and {row["engine"] for row in observations} == set(witnesses)
                and all(row["idle_timeout_ms"] == 1000 and row["reused_before_idle"] is True
                        and row["same_client_tuple"] is True and row["reopened_after_idle"] is True
                        and row["expiry_witness"] == witnesses[row["engine"]]
                        and row["echo_datagrams"] == [f"{row['engine']}-{i}" for i in range(3)]
                        for row in observations), "incomplete UDP idle observations")
        return "partial", {"full"}, {UDP_TIMEOUT}
    if path == VERTICAL:
        require(selector in {"stream", "mail"}, f"missing vertical selector: {link}")
        return "partial", {"full"}, check_vertical(data, selector, source, digests["full"])
    request_id = EVIDENCE / "https-request-id"
    if path == request_id / "patched-build-result.json":
        require(not sep and data["source_commit"] == source and data["compiler_code"] == "E0505"
                and data["exit_status"] == 101 and data["candidate_sha256"] is None,
                "failed build evidence differs")
        return "build-failure", set(), set()
    if path == request_id / "paired-v2-result.json":
        require(not sep and data["build"]["snapshot"]["base"] == source
                and data["control_sha256"] == digests["full"]
                and data["candidate_sha256"] != digests["full"]
                and data["passes_retention_gate"] is True and len(data["saved_calls_per_request"]) == 5
                and min(data["saved_calls_per_request"]) >= 0.875,
                "paired allocator evidence differs")
        return "diagnostic", {"full"}, set()
    if path == BETA.parent / "request-id-v2/result.json":
        pair = read(request_id / "paired-v2-result.json")
        require(not sep and data["distribution"] == "experimental-v2-local"
                and data["source"]["proxy_base_commit"] == source
                and data["sha256"]["cauce"] == pair["candidate_sha256"]
                and data["sha256"]["cauce-collector"] == read(BETA)["sha256"]["cauce-collector"]
                and data["proxy"]["check"] and data["proxy"]["status"] == 200
                and data["collector"]["integrity_check"] == "ok"
                and data["collector"]["events_after_each"] == [1, 1],
                "experimental package identity or smoke differs")
        return "local-release", {"full"}, set()
    if path == BETA:
        require(not sep and data["distribution"] == "local-beta-candidate"
                and data["source"]["source_commit"] == source and data["proxy"]["status"] == 200
                and data["collector"]["integrity_check"] == "ok", "beta package observation missing")
        return "local-release", {"full"}, set()
    if path.parent.parent == VERTICAL.parent and path.parent.name in MIGRATION:
        filename, profiles = MIGRATION[path.parent.name]
        require(not sep and path.name == filename and data["cauce_check"] is True,
                "migration needs the reviewed runtime receipt")
        if "passed" in data:
            require(data["passed"] is True and data["qualified"] is False, "migration scope differs")
        else:
            require(data["exit_status"] == 0 and data["yaml_sha256_before"] == data["yaml_sha256_after"],
                    "migration YAML or runtime evidence differs")
        return "partial", profiles, set()
    raise ValueError(f"receipt is outside the supported operational schemas: {link}")


def validate(text):
    lines = text.splitlines()
    require(lines.count(HEADER) == 1, "missing or duplicate matrix header")
    offset = lines.index(HEADER)
    source, digests = load_identity()
    backlog = {row["task_id"]: row for line in (ROOT / "compatibility/nginx-gap-backlog.jsonl").read_text().splitlines()
               if (row := json.loads(line)).get("task_id")}
    seen, titles, tracked, covered = set(), set(), set(), set()
    for line in lines[offset + 2:]:
        if not line.startswith("|"):
            break
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        require(len(cells) == 8 and all(cells), "matrix row requires eight nonempty fields")
        key, level, profile_list, title, _, links, owner, closure = cells
        require(re.fullmatch(r"[a-z][a-z0-9-]*", key) and key not in seen
                and title.casefold() not in titles, f"invalid or duplicate obligation: {key}")
        require(level in LEVELS, f"unsupported level {level}: {key}; exact proofs belong to the live verifier")
        profiles = profile_list.split(",")
        require(len(profiles) == len(set(profiles)) and set(profiles) <= PROFILES, f"invalid profiles: {key}")
        require(owner != "-" and closure != "-", f"missing technical owner or exit criterion: {key}")
        references = LINK.findall(links)
        require(references and len(references) == len(set(references)), f"missing or duplicate evidence: {key}")
        if key == "mail":
            require({f"../milestone-16c/{IMAP_STARTTLS.name}", f"../milestone-16c/{VERTICAL.name}#mail"}
                    <= set(references), "Mail requires both SMTP and IMAP receipts")
        backed, registrations = set(), set()
        for link in references:
            kind, available, ids = evidence(link, source, digests)
            if kind == level or (level == "partial" and kind == "functional"):
                backed.update(available)
            registrations.update(ids)
        if level == "pending-exact":
            require(not backed and key == "exact-16c", "exact tracking belongs to its separate register")
        else:
            require(set(profiles) <= backed, f"claim lacks supporting observations for {key}: {sorted(set(profiles) - backed)}")
        expected_registrations = STREAM | {UDP_TIMEOUT} if key == "stream" else {STARTTLS} if key == "mail" else set()
        require(registrations == expected_registrations, f"wrong registration evidence for {key}")
        require(not tracked & registrations, f"duplicate registration in matrix: {key}")
        for register in registrations:
            require(backlog[register]["status"] == "partial" and backlog[register]["verified_equivalent"] is False,
                    f"vertical changed status in the reference inventory: {register}")
        tracked.update(registrations)
        seen.add(key)
        titles.add(title.casefold())
        covered.update(profiles)
    require(seen and covered == PROFILES, "matrix lacks obligations or profile coverage")
    require(tracked == STREAM | {STARTTLS, UDP_TIMEOUT}, "matrix lacks reviewed vertical registration evidence")
    return {"passed": True, "rows": len(seen), "profiles": sorted(covered), "partial_registrations": sorted(tracked)}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        print(json.dumps(validate(MATRIX.read_text()), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"16C matrix: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
