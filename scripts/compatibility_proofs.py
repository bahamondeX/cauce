"""Validation of live differential observations against reviewed test specifications."""

import base64

ENGINES = {"nginx", "cauce"}
UDP_MAX_DATAGRAMS = 16
UDP_MAX_DATAGRAM_BYTES = 8192
UDP_MAX_TIMEOUT_MS = 3000
TLS_ALPN_ALERT = "TLSV1_ALERT_NO_APPLICATION_PROTOCOL"
TLS_MAX_PAYLOAD = 4096
SMTP_EXPECTED = {
    "smtp-starttls": {"greeting_code": 220, "ehlo_code": 250, "starttls_advertised": True,
                      "upgrade_code": 220, "tls_version": "TLSv1.3",
                      "tls_ehlo_code": 250, "tls_starttls_advertised": False},
    "smtp-starttls-wrong-name": {"greeting_code": 220, "ehlo_code": 250, "starttls_advertised": True,
                                 "upgrade_code": 220, "tls_verify_code": 62, "post_tls_commands": 0},
    "smtp-implicit-tls": {"greeting_code": 220, "tls_version": "TLSv1.3",
                          "tls_ehlo_code": 250, "tls_starttls_advertised": False},
}
OBLIGATIONS = {"valid_arguments", "invalid_arguments", "defaults", "contexts",
               "inheritance", "boundary", "interactions", "observable"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def indexed(rows, key):
    items = {row[key]: row for row in rows}
    require(len(items) == len(rows), "duplicate case identity")
    return items


def decode_datagrams(values):
    require(isinstance(values, list) and 1 <= len(values) <= UDP_MAX_DATAGRAMS,
            "invalid UDP datagram count")
    packets = []
    for value in values:
        require(isinstance(value, str) and len(value) <= 4 * ((UDP_MAX_DATAGRAM_BYTES + 2) // 3),
                "invalid UDP datagram encoding or size")
        packet = base64.b64decode(value, validate=True)
        require(len(packet) <= UDP_MAX_DATAGRAM_BYTES and base64.b64encode(packet).decode() == value,
                "invalid UDP datagram encoding or size")
        packets.append(packet)
    return packets


def udp_stimulus(spec):
    timeout = spec.get("timeout_ms")
    require(type(timeout) is int and 0 < timeout <= UDP_MAX_TIMEOUT_MS, "invalid UDP fixture deadline")
    sent = decode_datagrams(spec.get("send_datagrams_base64"))
    if "silence_ms" in spec:
        silence = spec["silence_ms"]
        require(type(silence) is int and 0 < silence < timeout, "invalid UDP silence window")
        require(len(sent) == 1 and spec.get("expected_datagrams_base64") == [],
                "UDP silence cases require one stimulus and no expected replies")
        return sent, timeout / 1000
    expected = decode_datagrams(spec.get("expected_datagrams_base64"))
    require(len(sent) == 1 or len(sent) == len(expected),
            "multiple UDP stimuli require one expected reply each")
    return sent, timeout / 1000


def tls_payload(encoded):
    require(isinstance(encoded, str) and len(encoded) <= 4 * ((TLS_MAX_PAYLOAD + 2) // 3),
            "invalid Stream TLS payload encoding or size")
    payload = base64.b64decode(encoded, validate=True)
    require(len(payload) <= TLS_MAX_PAYLOAD and base64.b64encode(payload).decode() == encoded,
            "invalid Stream TLS payload encoding or size")
    return payload


def tls_stimulus(spec):
    timeout = spec.get("timeout_ms")
    require(type(timeout) is int and 0 < timeout <= 3000, "invalid Stream TLS fixture deadline")
    require(all(isinstance(spec.get(key), str) and spec[key]
                for key in ("tls_ca_file", "tls_server_name")), "missing Stream TLS trust settings")
    offered = spec.get("alpn_offered")
    require(isinstance(offered, list) and len(offered) <= 16 and all(
        isinstance(item, str) and item.isascii() and 1 <= len(item) <= 255 for item in offered),
        "invalid Stream TLS ALPN offer")
    sent = tls_payload(spec["send_base64"])
    expected = tls_payload(spec["expected_body_base64"])
    selected = spec["expected_alpn"]
    require((selected is None or selected in offered) and bool(sent) == bool(expected)
            and (sent or (selected is None and offered)),
            "Stream TLS cases require an echo or an offered protocol with an expected alert")
    return sent, len(expected), timeout / 1000


def smtp_deadline(spec):
    require(set(spec) <= {"wire_stream", "name", "target", "timeout_ms",
                          "tls_ca_file", "tls_server_name"}, "unexpected SMTP fixture fields")
    timeout = spec.get("timeout_ms")
    require(type(timeout) is int and 0 < timeout <= 3000, "invalid SMTP fixture deadline")
    require(all(isinstance(spec.get(key), str) and spec[key]
                for key in ("tls_ca_file", "tls_server_name")), "missing SMTP trust settings")
    return timeout / 1000


def validate_matrix(contract, requests, rejections, reload, *, module_interaction=False):
    request_names = set(indexed(requests, "name"))
    rejection_names = set(indexed(rejections, "name"))
    require(not request_names & rejection_names, "request and rejection case identities collide")
    required = contract["required"]
    required_categories = {"interactions", "observable"} if module_interaction else OBLIGATIONS
    require(required_categories <= required.keys() and contract["excluded_comparisons"],
            "incomplete proof obligations or comparison scope")
    require(bool(contract["applicability"]), "missing applicability conditions")
    require(set().union(*map(set, required.values())) == request_names | rejection_names,
            "missing or unrelated fixture case")
    for category, names in required.items():
        eligible = (rejection_names if category == "invalid_arguments" else request_names | rejection_names
                    if category == "contexts" else request_names)
        require(names and len(set(names)) == len(names) and set(names) <= eligible,
                f"invalid required cases for {category}")
    if "reload" in required:
        observed = [case["name"] for case in requests if case.get("after_reload")]
        require(reload and observed and set(observed) <= set(required["reload"])
                and set(required["reload"]) - set(observed), "incomplete reload matrix")
    for case in rejections:
        require(set(case["error"]) == ENGINES and "reference" in case, "rejection requires both engines")
    for case in requests:
        if case.get("wire_stream") == "tcp":
            require("status" not in case and not case.get("headers") and "expected_body" in case,
                    "Stream TCP cases require expected bytes without HTTP fields")
        if case.get("wire_stream") == "udp":
            require(set(case) <= {"wire_stream", "name", "target", "connect_ports", "after_reload",
                                  "delay_before_ms", "timeout_ms", "silence_ms", "send_datagrams_base64",
                                  "expected_datagrams_base64"}, "unexpected UDP fixture fields")
            udp_stimulus(case)
        if case.get("wire_stream") == "tls":
            require(set(case) <= {"wire_stream", "name", "target", "connect_ports", "timeout_ms",
                                  "tls_ca_file", "tls_server_name", "alpn_offered", "expected_alpn",
                                  "send_base64", "expected_body_base64"}, "unexpected Stream TLS fixture fields")
            tls_stimulus(case)
        if case.get("wire_stream") in SMTP_EXPECTED:
            smtp_deadline(case)
        require(set(case.get("expected_headers", {})) <= set(case.get("headers", ())),
                "expected header is absent from comparison")
        body_keys = {"expected_body", "expected_body_base64"} & case.keys()
        require(len(body_keys) <= 1 and (case.get("compare_body", True) or not body_keys),
                "ambiguous or excluded expected body")
        if "expected_body_base64" in body_keys:
            base64.b64decode(case["expected_body_base64"], validate=True)
        require(set(case.get("expected_trailers", {})) <= set(case.get("trailers", ()))
                and ("trailers" not in case or case.get("wire_h2") in {"grpc", "proxy"}
                     or case.get("wire_http1_trailers") is True),
                "expected trailers require a wire comparison")


def normalize(raw, spec):
    if spec.get("wire_stream") in SMTP_EXPECTED:
        expected = SMTP_EXPECTED[spec["wire_stream"]]
        require(set(raw) == set(expected) and all(
            type(raw[key]) is type(value) for key, value in expected.items()),
            "invalid SMTP TLS observation")
        return dict(raw)
    if spec.get("wire_stream") == "tls":
        require(set(raw) == {"alpn", "alert", "sent_base64", "body_base64"},
                "invalid Stream TLS observation")
        tls_payload(raw["sent_base64"])
        tls_payload(raw["body_base64"])
        require((raw["alert"] is None and (raw["alpn"] is None or raw["alpn"] in spec["alpn_offered"]))
                or (raw["alert"] == TLS_ALPN_ALERT and raw["alpn"] is None
                    and raw["sent_base64"] == raw["body_base64"] == ""),
                "invalid Stream TLS negotiation or alert")
        return dict(raw)
    if spec.get("wire_stream") == "udp":
        if "silence_ms" in raw:
            require(set(raw) == {"datagrams_base64", "silence_ms"}
                    and raw["datagrams_base64"] == []
                    and type(raw["silence_ms"]) is int and raw["silence_ms"] == spec.get("silence_ms"),
                    "invalid UDP silence observation")
            return dict(raw)
        require(set(raw) in ({"datagrams_base64"}, {"datagrams_base64", "timed_out"}),
                "missing UDP datagram observation")
        packets = decode_datagrams(raw["datagrams_base64"])
        if "timed_out" in raw:
            require(raw["timed_out"] is True and "silence_ms" not in spec
                    and len(packets) < len(spec["expected_datagrams_base64"]),
                    "invalid partial UDP observation")
        return dict(raw)
    if spec.get("wire_stream") == "tcp":
        require(set(raw) == {"body_base64", "eof"} and raw["eof"] is True,
                "missing Stream TCP close observation")
        base64.b64decode(raw["body_base64"], validate=True)
        return dict(raw)
    require(type(raw["status"]) is int and 100 <= raw["status"] <= 599, "invalid HTTP status")
    headers = {}
    for name, value in raw["headers"]:
        headers.setdefault(name.lower(), []).append(value)
    base64.b64decode(raw["body_base64"], validate=True)
    result = {"status": raw["status"], "headers": {name: headers.get(name, []) for name in spec.get("headers", ())}}
    if spec.get("compare_body", True):
        result["body_base64"] = raw["body_base64"]
    if "trailers" in spec:
        trailers = {}
        for name, value in raw["trailers"]:
            trailers.setdefault(name.lower(), []).append(value)
        result["trailers"] = {name: trailers.get(name, []) for name in spec["trailers"]}
    if "truncated" in spec:
        require(type(raw.get("truncated")) is bool, "missing response framing observation")
        result["truncated"] = raw["truncated"]
    return result


def differential_match(spec, left, right):
    if spec.get("wire_stream") in SMTP_EXPECTED:
        return left == right == SMTP_EXPECTED[spec["wire_stream"]]
    if spec.get("wire_stream") == "tls":
        return left == right == {
            "alpn": spec["expected_alpn"],
            "alert": TLS_ALPN_ALERT if not spec["send_base64"] else None,
            "sent_base64": spec["send_base64"], "body_base64": spec["expected_body_base64"],
        }
    if spec.get("wire_stream") == "udp":
        expected = {"datagrams_base64": spec["expected_datagrams_base64"]}
        if "silence_ms" in spec:
            expected["silence_ms"] = spec["silence_ms"]
        return left == right == expected
    expected_body = spec.get("expected_body_base64")
    if "expected_body" in spec:
        expected_body = base64.b64encode(spec["expected_body"].encode()).decode()
    if spec.get("wire_stream") == "tcp":
        return left == right and left["eof"] is True and left["body_base64"] == expected_body
    return (left == right and left["status"] == spec["status"]
            and (expected_body is None or left.get("body_base64") == expected_body)
            and ("truncated" not in spec or left.get("truncated") is spec["truncated"])
            and all(left["headers"].get(name) == values for name, values in spec.get("expected_headers", {}).items())
            and all(left["trailers"].get(name) == values for name, values in spec.get("expected_trailers", {}).items()))


def raw_headers_match(spec, raw):
    for engine, expected in spec.get("expected_raw_headers", {}).items():
        for field, values in expected.items():
            if [value for name, value in raw[engine]["headers"] if name.lower() == field] != values:
                return False
    return True


def validate_execution(section, requests, rejections, rejected_inputs):
    require(set(section["lifecycle"]) == ENGINES and all(
        side["started"] and side["exit_status"] == 0 and not side["forced_kill"]
        for side in section["lifecycle"].values()), "missing clean process lifecycle")
    actual_requests = indexed(section["cases"], "case")
    actual_rejections = indexed(section["configuration_rejections"], "case")
    require(list(actual_requests) == [case["name"] for case in requests]
            and list(actual_rejections) == [case["name"] for case in rejections],
            "missing, skipped, reordered, or unrelated case")
    for spec in requests:
        case = actual_requests[spec["name"]]
        require(case["input"] == spec and case["target"] == spec["target"]
                and case["compared_body"] == spec.get("compare_body", True)
                and set(case["raw"]) == ENGINES, "request stimulus or observation mismatch")
        require(case["passed"] is True and all(normalize(case["raw"][engine], spec) == case[engine]
                for engine in ENGINES) and differential_match(spec, case["nginx"], case["cauce"])
                and raw_headers_match(spec, case["raw"]),
                f"differential assertion failed for {spec['name']}")
    for spec in rejections:
        case = actual_rejections[spec["name"]]
        require(case["input"] == spec and case["configurations"] == rejected_inputs[spec["name"]]
                and set(case["observations"]) == ENGINES, "rejection stimulus or observation mismatch")
        require(case["passed"] is True and all(
            type(side["exit_status"]) is int and side["exit_status"] > 0 and side["expected_diagnostic"] is True
            and spec["error"][engine] in side["stderr"] for engine, side in case["observations"].items()),
            f"rejection assertion failed for {spec['name']}")


def aggregate_module(applicable, results, interaction):
    """Consume only outputs from the live verifier for a single build pair."""
    registrations = indexed(results, "registration")
    return bool(applicable and set(registrations) == set(applicable)
                and all(result["qualified"] for result in results)
                and interaction and interaction["passed"] and interaction["kind"] == "module-interaction")
