"""Run one response visibility contract against five independent wire adapters."""

from copy import deepcopy
import socketserver
import ssl
import struct
import threading

from application.test_application import receive, record
from socket_keepalive import h2_request


def fixture(protocol, config, port, resources, _folder, *, tls=False):
    fields = [
        ("x-hidden", "internal"), ("x-hidden", "second"),
        ("x-other", "visible"), ("x-pad", "padding"),
        ("x-accel-buffering", "no"),
    ]

    server_tls = None
    if tls:
        from tls_gateway import issue, openssl

        certificates = _folder / "origin-certificates"
        certificates.mkdir(parents=True)
        openssl(certificates, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=visibility-fixture", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca-key.pem", "-out", "ca.pem")
        issue(certificates, 1, "backend", "ca", "serverAuth", "backend.test")
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(certificates / "backend.pem", certificates / "backend-key.pem")
        if protocol == "grpc":
            server_tls.set_alpn_protocols(["h2"])

    class Origin(socketserver.StreamRequestHandler):
        def setup(self):
            if server_tls:
                self.request = server_tls.wrap_socket(self.request, server_side=True)
            super().setup()

        def finish(self):
            super().finish()
            if server_tls and protocol != "grpc":
                try:
                    self.request.unwrap().close()
                except OSError:
                    pass

        def handle(self):
            self.connection.settimeout(2)
            http_status = b"200 OK"
            if protocol == "grpc":
                stream = h2_request(self.rfile, self.wfile)
                if stream is None:
                    return
                while frame := self.rfile.read(9):
                    self.rfile.read(int.from_bytes(frame[:3], "big"))
                    if frame[3] == 0 and frame[4] & 1:
                        break
                else:
                    return
                block = bytearray(b"\x88")
                for name, value in [("content-type", "application/grpc"), *fields]:
                    block.extend(bytes([0, len(name)]) + name.encode() + bytes([len(value)]) + value.encode())
                self.wfile.write(len(block).to_bytes(3, "big") + b"\x01\x04" + struct.pack("!I", stream) + block)
                trailers = bytearray()
                for name, value in [("grpc-status", "0"), ("x-hidden", "trailer-one"),
                                    ("x-hidden", "trailer-two"), ("x-other", "trailer-other")]:
                    trailers.extend(bytes([0, len(name)]) + name.encode() + bytes([len(value)]) + value.encode())
                self.wfile.write(len(trailers).to_bytes(3, "big") + b"\x01\x05" + struct.pack("!I", stream) + trailers)
                # Allow the receiver to finish the HTTP/2 stream before TCP closes.
                self.connection.settimeout(0.25)
                try:
                    self.rfile.read(9)
                except OSError:
                    pass
                return
            if protocol == "proxy":
                line = self.rfile.readline()
                if not line:
                    return
                while self.rfile.readline() not in (b"\r\n", b""):
                    pass
                if line.split()[1] == b"/intercept":
                    http_status = b"404 Not Found"
                if line.split()[1].startswith(b"/wire-trailers"):
                    self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                                     b"Transfer-Encoding: chunked\r\nTrailer: X-Hidden, X-Other\r\n\r\n"
                                     b"6\r\norigin\r\n0\r\nX-Hidden: trailer-one\r\n"
                                     b"X-Other: trailer-other\r\n\r\n")
                    return
            elif protocol == "fastcgi":
                while item := receive(self.rfile):
                    if item == (5, b""):
                        break
                else:
                    return
            elif protocol == "scgi":
                digits = bytearray()
                while (byte := self.rfile.read(1)).isdigit():
                    digits.extend(byte)
                if byte != b":":
                    return
                self.rfile.read(int(digits) + 1)
            else:
                envelope = self.rfile.read(4)
                if len(envelope) != 4:
                    return
                self.rfile.read(struct.unpack("<BHB", envelope)[1])

            start = ("HTTP/1.1 " + http_status.decode() + "\r\nConnection: close"
                     if protocol == "proxy" else "Status: 200 OK")
            message = start + "\r\nContent-Length: 6\r\nCache-Control: public, max-age=60\r\n"
            message += "".join(f"{n}: {v}\r\n" for n, v in fields)
            data = (message + "\r\norigin").encode()
            if protocol == "fastcgi":
                data = record(6, data) + record(6) + record(3, bytes(8))
            self.wfile.write(data)

    server = resources.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    resources.callback(server.shutdown)
    origin = f"127.0.0.1:{server.server_address[1]}"
    transport = {"proxy": "http1", "grpc": "http2"}.get(protocol, protocol)
    config["upstreams"] = [{
        "id": "origin", "address": origin, "host": "origin.test", "protocol": transport,
        "isolation": "visibility", "connections": 4, "idle_connections": 0, "failure_backoff_ms": 100,
    }]
    if tls:
        config["upstreams"][0]["tls"] = {"server_name": "backend.test", "ca_file": str(certificates / "ca.pem")}

    def route(name, path, policy=None, parent=None):
        row = {"id": name, "host": "compat.test", "path_prefix": path,
               "path_match": "exact", "upstreams": ["origin"]}
        if policy is not None:
            row["http_policy"] = {"upstream_response_headers": policy}
        if parent:
            row["parent"] = parent
        if protocol == "fastcgi":
            row["application"] = {"document_root": "/fixture", "script": "index.php", "script_name": "/index.php"}
        elif protocol in ("scgi", "uwsgi"):
            row["application"] = {}
        return row

    config["http_policy"] = {"upstream_response_headers": {"defaults": "nginx_1_30_8", "hide": ["X-Hidden"]}}
    config["server_policies"] = {"compat.test": {"upstream_response_headers": {"pass": ["X-Pad"]}}}
    parent = route("parent", "/nested")
    parent["path_match"] = "literal_prefix"
    config["routes"] = [
        route("pass", "/nested/pass", {"pass": ["x-HIDDEN"]}, "parent"),
        route("replace", "/nested/replace", {"hide": ["X-Other"]}, "parent"),
        parent, route("inherited", "/inherited"), route("reload", "/reload"),
    ]
    scheme = {"proxy": "http://", "grpc": "grpc://"}.get(protocol, "")
    if tls:
        scheme = {"proxy": "https://", "grpc": "grpcs://", "uwsgi": "suwsgi://"}[protocol]
    handler = f"{protocol}_pass {scheme}{origin};"
    hide = f"{protocol}_hide_header"
    passed = f"{protocol}_pass_header"
    h2 = ""
    if protocol == "grpc":
        config["http2"] = {**config.get("http2", {}), "enabled": True}
        h2 = "http2 on;"
    server = f"server {{ listen 127.0.0.1:{port}; server_name compat.test; {h2}"
    security = ""
    if tls:
        security = (f'{protocol}_ssl_verify on; {protocol}_ssl_name backend.test; {protocol}_ssl_server_name on; '
                    f'{protocol}_ssl_trusted_certificate "{certificates}/ca.pem";')
    reference = f"""{security} {hide} X-Hidden;
        {server}
          {passed} X-Pad;
          location = /inherited {{ {handler} }}
          location = /reload {{ {handler} }}
          location /nested {{
            {handler}
            location = /nested/pass {{ {handler} {passed} x-HIDDEN; }}
            location = /nested/replace {{ {handler} {hide} X-Other; }}
          }}
        }}
    """
    def case(name, target, hidden, other, pad):
        expected = {"x-hidden": hidden, "x-other": other, "x-pad": pad, "x-accel-buffering": []}
        return {"name": name, "target": target, "status": 200, "headers": list(expected),
                "expected_headers": expected,
                **({"wire_h2": "grpc", "host": "compat.test", "expected_body": ""}
                   if protocol == "grpc" else {"expected_body": "origin"})}

    cases = [
        case("http-hide-server-pass", "/inherited", [], ["visible"], ["padding"]),
        case("inherit-both-in-parent", "/nested", [], ["visible"], ["padding"]),
        case("replace-pass-and-restore-duplicates", "/nested/pass", ["internal", "second"],
             ["visible"], [] if protocol == "proxy" else ["padding"]),
        case("replace-hide-independently", "/nested/replace", ["internal", "second"], [], ["padding"]),
        case("before-visibility-reload", "/reload", [], ["visible"], ["padding"]),
    ]
    if protocol != "grpc":
        _folder.mkdir(parents=True, exist_ok=True)
        child = route("auth-child", "/verify", {"hide": ["X-Other"]})
        child["internal"] = True
        parent = {
            "id": "auth-parent", "host": "compat.test", "path_match": "exact", "path_prefix": "/auth",
            "content": {"type": "direct", "status": 200, "body": "authorized"},
            "http_policy": {
                "authentication": {"request": {
                    "target": "/verify",
                    "set_expression": {"auth_result": "$upstream_http_x_other|$sent_http_x_other"},
                }},
                "response_add": [{"name": "X-Auth-Result", "value_expression": "$auth_result"}],
            },
        }
        config["routes"].extend([child, parent])
        reference = reference.rstrip()[:-1] + f"""
          location = /verify {{ internal; {handler} {hide} X-Other; }}
          location = /auth {{
            auth_request /verify;
            auth_request_set $auth_result "${{upstream_http_x_other}}|${{sent_http_x_other}}";
            add_header X-Auth-Result $auth_result;
            root "{_folder}";
            try_files /authorized =404;
          }}
        }}
        """
        (_folder / "authorized").write_text("authorized")
        cases.append({
            "name": "authorization-origin-view-independent-of-visibility", "target": "/auth",
            "status": 200, "expected_body": "authorized", "headers": ["x-auth-result"],
            "expected_headers": {"x-auth-result": ["visible|"]},
        })
        cached = route("cache", "/cache")
        cached["cache"] = {"ttl": "60s"}
        config["routes"].append(cached)
        reference = (f'{protocol}_cache_path "{_folder}/cache" keys_zone=cache:1m;\n'
                     + reference.rstrip()[:-1]
                     + f"location = /cache {{ {handler} {protocol}_cache cache; "
                       f"{protocol}_cache_key $request_uri; {protocol}_ignore_headers X-Accel-Buffering; "
                       "add_header X-Cache-Lab $upstream_cache_status; }\n}")
        cases.extend([
            case("cached-origin-fill", "/cache", [], ["visible"], ["padding"]),
            case("cached-origin-hit", "/cache", [], ["visible"], ["padding"]),
        ])
        cases[-1]["expected_raw_headers"] = {
            "nginx": {"x-cache-lab": ["HIT"]},
            "cauce": {"cache-status": ["Cauce; hit"]},
        }
    if protocol == "grpc":
        for case_input in cases:
            trailers = {"x-hidden": ["trailer-one", "trailer-two"] if case_input["expected_headers"]["x-hidden"] else [],
                        "x-other": ["trailer-other"] if case_input["expected_headers"]["x-other"] else [],
                        "grpc-status": ["0"]}
            case_input.update(trailers=list(trailers), expected_trailers=trailers)
    if protocol == "proxy":
        intercepted = route("intercept", "/intercept", {"pass": ["X-Hidden"]})
        intercepted["http_policy"].update(intercept_errors=True, error_pages=[{
            "statuses": [404], "target": "/intercept-local", "response_status": "destination",
        }])
        config["routes"].extend([intercepted, {
            "id": "intercept-local", "host": "compat.test", "path_prefix": "/intercept-local",
            "path_match": "exact", "internal": True,
            "content": {"type": "direct", "status": 200, "body": "intercepted"},
        }])
        reference = reference.rstrip()[:-1] + f"""
          location = /intercept {{ {handler} {passed} X-Hidden;
            proxy_intercept_errors on; error_page 404 = /intercept-local;
          }}
          location = /intercept-local {{ internal; return 200 intercepted; }}
        }}
        """
        cases.append({"name": "intercept-discards-origin-fields", "target": "/intercept", "status": 200,
                      "expected_body": "intercepted", "headers": ["x-hidden", "x-other"],
                      "expected_headers": {"x-hidden": [], "x-other": []}})
        for variant, allow in (("hide", False), ("pass", True)):
            path = f"/wire-trailers-{variant}"
            config["routes"].append(route(f"wire-{variant}", path, {"pass": ["X-Hidden"]} if allow else None))
            line = (f"location = {path} {{ {handler} proxy_pass_trailers on; proxy_buffering off;"
                    ' proxy_http_version 1.1; proxy_set_header Connection "te"; proxy_set_header TE "trailers";'
                    + (f" {passed} X-Hidden;" if allow else "") + " }")
            reference = reference.rstrip()[:-1] + line + "\n}"
            trailers = {"x-hidden": ["trailer-one"] if allow else [], "x-other": ["trailer-other"]}
            cases.append({"name": f"http1-trailer-{variant}", "target": path, "status": 200,
                          "expected_body": "origin", "wire_http1_trailers": True,
                          "request_headers": {"TE": "trailers", "Connection": "TE"},
                          "trailers": list(trailers), "expected_trailers": trailers})
    updated = deepcopy(config)
    next(row for row in updated["routes"] if row["id"] == "reload")["http_policy"] = {
        "upstream_response_headers": {"pass": ["X-Hidden", "X-Pad"]}}
    final_case = case("visibility-reload-passes-repeated-fields", "/reload", ["internal", "second"], ["visible"], ["padding"])
    final_case["after_reload"] = True
    if protocol == "grpc":
        trailers = {"x-hidden": ["trailer-one", "trailer-two"], "x-other": ["trailer-other"], "grpc-status": ["0"]}
        final_case.update(trailers=list(trailers), expected_trailers=trailers)
    cases.append(final_case)
    changed = reference.replace(f"location = /reload {{ {handler} }}",
                                f"location = /reload {{ {handler} {passed} X-Hidden; {passed} X-Pad; }}")
    rejections = [
        {"name": f"reject-{field}-arity", "routes": [route("bad", "/bad", {field: "X-Hidden"})],
         "reference": server + f" location /bad {{ {handler} {directive}; }} }}",
         "error": {"nginx": "invalid number of arguments", "cauce": "invalid YAML"}}
        for field, directive in (("hide", hide), ("pass", passed))
    ]
    return reference, cases, rejections, (changed, updated)
