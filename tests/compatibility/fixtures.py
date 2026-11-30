"""Per-module request data and independently rendered loopback configurations."""

from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import tempfile
import threading

from tls_gateway import issue, openssl
from mail_starttls import smtp as mail_smtp_starttls, smtp_implicit as mail_smtp_implicit, smtp_wrong_name
from stream_return import interaction as stream_return_interaction, registration as stream_return_registration
from stream_access import allow as stream_allow, deny as stream_deny
from stream_tls_alpn import alpn as stream_tls_alpn
from stream_tls_alpn import boundaries as stream_tls_alpn_boundaries, inheritance as stream_tls_alpn_inheritance
from stream_udp import access as stream_udp_access, echo as stream_udp_echo
from stream_udp import multiple_responses as stream_udp_multiple_responses


def proxy(config, reference_port, resources, folder):
    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            body = self.headers.get("X-Tenant", "missing").encode()
            self.send_response(404 if self.path == "/missing" else 200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Hidden", "internal")
            self.send_header("X-Repeated", "first")
            self.send_header("X-Repeated", "second")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    backend = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    resources.callback(backend.shutdown)
    address = f"127.0.0.1:{backend.server_port}"
    config["upstreams"] = [{"id": "backend", "address": address, "host": "origin.test",
                            "isolation": "fixture", "connections": 4, "idle_connections": 2,
                            "failure_backoff_ms": 100}]
    config["routes"] = [{"id": "proxy", "host": "compat.test", "path_prefix": "/", "upstreams": ["backend"],
                         "headers": {"request": {"set": {"X-Tenant": "fixture"}},
                                     "response": {"remove": ["X-Hidden"]}}}]
    tls_locations, tls_cases = proxy_sni(config, resources, folder)
    reference = f"""server {{ listen 127.0.0.1:{reference_port}; server_name compat.test;
    location / {{ proxy_pass http://{address}; proxy_set_header X-Tenant fixture;
                  proxy_hide_header X-Hidden; }}
    {tls_locations} }}"""
    return reference, [
        {"name": "override-client-header-and-hide-response-header", "target": "/", "status": 200,
         "request_headers": {"X-Tenant": "client"}, "expected_body": "fixture",
         "headers": ["x-hidden", "x-repeated", "content-length"]},
        {"name": "filter-upstream-error-and-retain-multiplicity", "target": "/missing", "status": 404,
         "expected_body": "fixture", "headers": ["x-hidden", "x-repeated", "content-length"]},
    ] + tls_cases, []


def proxy_sni(config, resources, folder):
    class TlsOrigin(BaseHTTPRequestHandler):
        def do_GET(self):
            body = (self.connection.fixture_sni or "no-sni").encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    certificates = folder / "origin-tls"
    certificates.mkdir(parents=True)
    openssl(certificates, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=compatibility-ca", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
            "-keyout", "ca-key.pem", "-out", "ca.pem")
    issue(certificates, 1, "backend", "ca", "serverAuth", "backend.test")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certificates / "backend.pem", certificates / "backend-key.pem")
    tls.set_servername_callback(lambda sock, name, _: setattr(sock, "fixture_sni", name))
    backend = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), TlsOrigin))
    backend.socket = tls.wrap_socket(backend.socket, server_side=True)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    resources.callback(backend.shutdown)
    address = f"127.0.0.1:{backend.server_port}"
    ca = str(certificates / "ca.pem")
    locations, cases = [], []
    for suffix, tls_name, sni in (("on", "backend.test", True), ("off", "backend.test", False),
                                  ("invalid-name", "wrong.test", False)):
        name = f"sni-{suffix}"
        path = f"/{name}"
        option = "on" if sni else "off"
        locations.append(f"""location = {path} {{ proxy_pass https://{address};
          proxy_ssl_name {tls_name}; proxy_ssl_trusted_certificate {json.dumps(ca)};
          proxy_ssl_verify on; proxy_ssl_server_name {option}; }}""")
        config["upstreams"].append({"id": name, "address": address, "host": "backend.test",
                                  "isolation": "fixture", "connections": 4, "idle_connections": 2,
                                  "failure_backoff_ms": 100,
                                  "tls": {"server_name": tls_name, "ca_file": ca, "send_sni": sni}})
        config["routes"].append({"id": name, "host": "compat.test", "path_match": "exact",
                                 "path_prefix": path, "upstreams": [name]})
        if suffix == "invalid-name":
            cases.append({"name": name, "target": path, "status": 502, "compare_body": False})
        else:
            cases.append({"name": name, "target": path, "status": 200,
                          "expected_body": tls_name if sni else "no-sni"})
    return "\n".join(locations), cases


def nested(config, reference_port, _resources, _folder):
    config["routes"] = []

    def route(id_, selector, literal, body, parent=None, scope=None):
        row = {"id": id_, "host": "compat.test", "path_match": selector,
               "content": {"type": "direct", "status": 200, "body": body}}
        row["path_pattern" if selector.startswith("regex") else "path_prefix"] = literal
        if parent:
            row["parent"] = parent
        if scope:
            row["headers"] = {"response": {"set": {"X-Scope": scope}}}
        config["routes"].append(row)

    route("root", "literal_prefix", "/", "root")
    route("nested-exact", "exact", "/nest/exact.outer", "nested-exact", "outer")
    route("outer", "literal_prefix", "/nest", "outer", scope="inherited")
    route("deep", "literal_prefix", "/nest/deep", "deep", "outer", "overridden")
    route("deep-exact", "exact", "/nest/deep/fixed", "deep-exact", "deep")
    route("quiet", "prefix_no_regex", "/nest/quiet", "quiet", "outer")
    route("local-regex", "regex", "[.]near$", "local-regex", "outer")
    route("regex-parent", "regex", "/reg/", "regex-parent")
    route("regex-child", "regex", "^/reg/exact$", "regex-child", "regex-parent")
    route("top-regex", "regex", "[.](near|outer)$", "top-regex")
    route("protected", "prefix_no_regex", "/shield", "protected")
    route("protected-child", "literal_prefix", "/shield/child", "protected-child", "protected")

    reference = f"""server {{ listen 127.0.0.1:{reference_port}; server_name compat.test;
      location / {{ return 200 root; }}
      location /nest {{
        add_header X-Scope inherited;
        location = /nest/exact.outer {{ return 200 nested-exact; }}
        location /nest/deep {{
          add_header X-Scope overridden;
          location = /nest/deep/fixed {{ return 200 deep-exact; }}
          return 200 deep;
        }}
        location ^~ /nest/quiet {{ return 200 quiet; }}
        location ~ [.]near$ {{ return 200 local-regex; }}
        return 200 outer;
      }}
      location ~ /reg/ {{
        location ~ ^/reg/exact$ {{ return 200 regex-child; }}
        return 200 regex-parent;
      }}
      location ~ [.](near|outer)$ {{ return 200 top-regex; }}
      location ^~ /shield {{
        location /shield/child {{ return 200 protected-child; }}
        return 200 protected;
      }}
    }}"""
    checks = [
        ("prefix-default", "/nest", "outer", "inherited"),
        ("literal-prefix-without-segment-boundary", "/nested", "outer", "inherited"),
        ("longest-child-and-header-override", "/nest/deep/relative", "deep", "overridden"),
        ("grandchild-inherits-nearest-override", "/nest/deep/fixed", "deep-exact", "overridden"),
        ("nested-exact-beats-server-regex", "/nest/exact.outer?fixture=1", "nested-exact", "inherited"),
        ("nested-regex-beats-server-regex", "/nest/file.near", "local-regex", "inherited"),
        ("nested-no-regex-suppresses-same-depth-regex", "/nest/quiet/file.near", "top-regex", None),
        ("server-regex-can-override-nested-prefix", "/nest/deep/file.outer", "top-regex", None),
        ("server-no-regex-protects-included-child", "/shield/child/file.outer", "protected-child", None),
        ("nested-location-below-regex", "/reg/exact", "regex-child", None),
        ("regex-parent-fallback", "/reg/fallback", "regex-parent", None),
        ("nested-regex-out-of-scope", "/other/file.near", "top-regex", None),
        ("unrelated-fallback", "/other", "root", None),
    ]
    accepted = [
        {"name": label, "target": path, "status": 200, "expected_body": body,
         "headers": ["x-scope"], "expected_headers": {"x-scope": [scope] if scope else []}}
        for label, path, body, scope in checks
    ]
    parent = config["routes"][2]
    exact = config["routes"][1]
    rejected = [
        {"name": "outside-enclosing-path", "routes": [parent, {**exact, "path_prefix": "/outside"}],
         "reference": f"server {{ listen 127.0.0.1:{reference_port}; location /nest {{ location = /outside {{ return 200 bad; }} }} }}",
         "error": {"cauce": "outside its parent", "nginx": "is outside location"}},
        {"name": "exact-parent-forbidden", "routes": [{**parent, "path_match": "exact"}, exact],
         "reference": f"server {{ listen 127.0.0.1:{reference_port}; location = /nest {{ location /nest/child {{ return 200 bad; }} }} }}",
         "error": {"cauce": "invalid parent location", "nginx": "cannot be inside the exact location"}},
        {"name": "cross-authority-parent", "routes": [parent, {**exact, "host": "other.test"}],
         "error": {"cauce": "invalid parent location or host"}},
        {"name": "literal-location-below-regex-is-rejected-by-cauce",
         "routes": [config["routes"][7], {**exact, "parent": "regex-parent", "path_prefix": "/reg/exact"}],
         "error": {"cauce": "literal location below a regex parent is unsupported"}},
        {"name": "cycle-in-location-graph",
         "routes": [{**parent, "parent": "nested-exact"},
                    {**exact, "path_prefix": "/nest", "path_match": "literal_prefix"}],
         "error": {"cauce": "cyclic or excessively nested location"}},
    ]
    return reference, accepted, rejected


def header_filter(config, reference_port, _resources, _folder):
    def direct(name, path, status, parent=None, additions=None):
        route = {"id": name, "host": "compat.test", "path_prefix": path,
                 "path_match": "literal_prefix" if parent is None else "exact",
                 "content": {"type": "direct", "status": status,
                             "body": "" if status == 204 else name}}
        if parent:
            route["parent"] = parent
        if additions is not None:
            route["headers"] = {"response_add": additions}
        return route

    fields = [{"name": "X-Result", "value": "first"}, {"name": "X-Result", "value": "second"},
              {"name": "X-Empty", "value": ""}, {"name": "X-Always", "value": "present", "always": True}]
    root = direct("root", "/status", 200, additions=fields)
    config["routes"] = [root, direct("ok", "/status/ok", 200, "root"),
                        direct("missing", "/status/missing", 404, "root"),
                        direct("no-content", "/status/no-content", 204, "root"),
                        direct("disabled", "/status/disabled", 200, "root", []),
                        direct("local", "/status/local", 200, "root", [{"name": "X-Result", "value": "local"}])]
    reference = f"""server {{ listen 127.0.0.1:{reference_port}; server_name compat.test;
      location /status {{
        add_header X-Result first;
        add_header X-Result second;
        add_header X-Empty "";
        add_header X-Always present always;
        location = /status/ok {{ return 200 ok; }}
        location = /status/missing {{ return 404 missing; }}
        location = /status/no-content {{ return 204; }}
        location = /status/disabled {{ add_header_inherit off; return 200 disabled; }}
        location = /status/local {{ add_header X-Result local; return 200 local; }}
        return 200 root;
      }}
    }}"""
    checks = [("ok", 200, ["first", "second"], ["present"]), ("missing", 404, [], ["present"]),
              ("no-content", 204, ["first", "second"], ["present"]),
              ("disabled", 200, [], []), ("local", 200, ["local"], [])]
    accepted = [{"name": f"literal-response-headers-{name}", "target": f"/status/{name}", "status": status,
                 "headers": ["x-result", "x-always", "x-empty"],
                 "expected_headers": {"x-result": values, "x-always": always, "x-empty": []},
                 "expected_body": "" if status == 204 else name} for name, status, values, always in checks]
    rejected = [
        {"name": "append-a-proxy-owned-header",
         "routes": [direct("bad", "/status", 200, additions=[{"name": "Content-Length", "value": "7"}])],
         "error": {"cauce": "invalid YAML configuration field, type or quantity"}},
        {"name": "response-header-byte-budget",
         "routes": [direct("bad", "/status", 200, additions=[{"name": "X-Large", "value": "a" * 4096}])],
         "error": {"cauce": "response header policy exceeds its edit or byte budget"}},
    ]
    return reference, accepted, rejected


def access(config, reference_port, _resources, folder):
    content = folder / "access-content"
    (content / "restricted").mkdir(parents=True)
    for path in ("open", "allowed", "restricted/inherited", "restricted/overridden"):
        (content / path).write_text("origin")

    def route(name, path, allowed=None, parent=None):
        result = {"id": name, "host": "compat.test", "path_prefix": path,
                  "content": {"type": "direct", "status": 200, "body": "origin"}}
        if allowed is not None:
            result["allow_clients"] = [allowed]
        if parent:
            result["parent"] = parent
        return result

    config["routes"] = [
        route("open", "/open"),
        route("allowed", "/allowed", "127.0.0.1/32"),
        route("restricted", "/restricted", "127.0.0.0/32"),
        route("inherited", "/restricted/inherited", parent="restricted"),
        route("overridden", "/restricted/overridden", "127.0.0.0/31", parent="restricted"),
    ]
    server = f"server {{ listen 127.0.0.1:{reference_port}; server_name compat.test;"
    reference = server + f"""root {json.dumps(str(content))};
      location = /open {{}}
      location = /allowed {{ allow 127.0.0.1/32; deny all; }}
      location /restricted {{
        allow 127.0.0.0/32;
        deny all;
        location = /restricted/inherited {{}}
        location = /restricted/overridden {{ allow 127.0.0.0/31; deny all; }}
      }}
    }}"""
    return reference, [
        {"name": "access-default-permits", "target": "/open", "status": 200, "expected_body": "origin"},
        {"name": "access-host-cidr", "target": "/allowed", "status": 200, "expected_body": "origin"},
        {"name": "access-inherited-denial", "target": "/restricted/inherited", "status": 403, "compare_body": False},
        {"name": "access-child-replaces-rule-set", "target": "/restricted/overridden",
         "status": 200, "expected_body": "origin"},
    ], [
        {"name": "access-rejects-out-of-range-prefix", "routes": [route("invalid", "/open", "127.0.0.1/33")],
         "reference": server + "location / { allow 127.0.0.1/33; } }",
         "error": {"nginx": "invalid parameter", "cauce": "invalid YAML configuration field, type or quantity"}},
    ]


MODULES = {"ngx_http_access_module": access, "ngx_http_core_module": nested,
           "ngx_http_headers_filter_module": header_filter, "ngx_http_proxy_module": proxy}


def internal(config, port, _resources, folder):
    host = "compat.test"
    variable_body = "$request_method|$host|$uri|$args|$scheme|$remote_addr"
    docroot = folder / "document-root"
    index = docroot / "idx"
    index.mkdir(parents=True)
    (index / "index.html").write_text("unselected disk representation")

    def route(id_, path, **settings):
        return {
            "id": id_, "host": host, "path_prefix": path,
            "content": {"type": "direct", "status": 200, "body": id_},
            **settings,
        }

    def rewrite(id_, path, target, **settings):
        value = route(id_, path, **settings)
        del value["content"]
        value["action"] = {"kind": "rewrite", "target": target}
        return value

    config["routes"] = [
        route("public", "/public"),
        route("private", "/private", internal=True),
        route("child", "/private/child", parent="private", content={
            "type": "direct", "status": 200, "body_expression": variable_body,
        }),
        rewrite("enter", "/enter", "/private/child"),
        rewrite("guarded", "/guarded", "/public", internal=True),
        route("error-entry", "/error-entry", content={"type": "direct", "status": 404},
              http_policy={"error_pages": [{"statuses": [404], "target": "/private/child?via=error",
                                            "response_status": "destination"}]}),
        route("try-entry", "/try-entry", content={"type": "static", "root": str(docroot), "try_files": ["$uri"],
                                                 "try_files_terminal": "/private/child?via=try"}),
        route("index-entry", "/idx/", content={"type": "static", "root": str(docroot), "index_reselect": True}),
        route("index-destination", "/idx/index.html", path_match="exact", internal=True,
              content={"type": "direct", "status": 200, "body_expression": variable_body}),
        route("toggle", "/toggle", headers={"response_add": [{"name": "X-Generation", "value": "one"}]}),
    ]
    server = f"server {{ listen 127.0.0.1:{port}; server_name {host};"
    reference = server + """
        location /public { return 200 public; }
        location /private {
            internal;
            return 200 private;
            location /private/child { return 200 "EXPRESSION"; }
        }
        location /enter { rewrite ^ /private/child last; }
        location /guarded { internal; rewrite ^ /public last; }
        location /error-entry { error_page 404 = /private/child?via=error; return 404; }
        location /try-entry { root DOCUMENT_ROOT; try_files $uri /private/child?via=try; }
        location /idx/ { root DOCUMENT_ROOT; index index.html; }
        location = /idx/index.html { internal; return 200 "EXPRESSION"; }
        location /toggle { add_header X-Generation one; return 200 toggle; }
    }""".replace("EXPRESSION", variable_body).replace("DOCUMENT_ROOT", json.dumps(str(docroot)))
    updated = {**config, "routes": config["routes"][:-1] + [route("toggle", "/toggle", internal=True)]}
    reload = (reference.replace("add_header X-Generation one;", "internal;"), updated)
    invalid = "invalid YAML configuration field, type or quantity"
    return reference, [
        {"name": "public-default-and-sibling", "target": "/public", "status": 200, "expected_body": "public"},
        {"name": "external-private", "target": "/private", "status": 404, "compare_body": False,
         "request_headers": {"X-Accel-Redirect": "/private", "X-Original-URI": "/enter",
                             "X-Forwarded-For": "127.0.0.1", "X-Cauce-Internal": "true"}},
        {"name": "inherited-private", "target": "/private/child", "status": 404, "compare_body": False},
        {"name": "guard-before-location-rewrite", "target": "/guarded", "status": 404, "compare_body": False},
        {"name": "rewrite-into-inherited-private", "target": "/enter?a=2", "status": 200,
         "expected_body": "GET|compat.test|/private/child|a=2|http|127.0.0.1"},
        {"name": "error-page-into-inherited-private", "target": "/error-entry?old=1", "status": 200,
         "method": "POST", "request_body": "fixture",
         "expected_body": "GET|compat.test|/private/child|via=error|http|127.0.0.1"},
        {"name": "try-files-into-inherited-private", "target": "/try-entry", "status": 200,
         "expected_body": "GET|compat.test|/private/child|via=try|http|127.0.0.1"},
        {"name": "index-into-private", "target": "/idx/?via=index", "status": 200,
         "expected_body": "GET|compat.test|/idx/index.html|via=index|http|127.0.0.1"},
        {"name": "generation-before", "target": "/toggle", "status": 200,
         "headers": ["x-generation"], "expected_headers": {"x-generation": ["one"]}, "expected_body": "toggle"},
        {"name": "generation-after", "target": "/toggle", "status": 404, "compare_body": False, "after_reload": True},
    ], [
        {"name": "reject-argument", "routes": [route("bad", "/bad", internal="off")],
         "reference": server + " location / { internal off; } }",
         "error": {"cauce": invalid, "nginx": "invalid number of arguments"}},
        {"name": "reject-server-context", "routes": [], "proxy_edits": {"internal": True},
         "reference": server + " internal; }",
         "error": {"cauce": invalid, "nginx": "directive is not allowed here"}},
        {"name": "reject-duplicate", "routes": [route("bad", "/bad", internal=True)], "duplicate_cauce": "internal",
         "reference": server + " location / { internal; internal; } }",
         "error": {"cauce": "invalid YAML", "nginx": "directive is duplicate"}},
    ], reload


PROOF_FIXTURES = {"http-core-internal": internal}


def scoped_headers(config, port, _resources, _folder):
    host = "compat.test"

    def addition(value):
        return {"name": "X-Order", "value": value}

    def route(name, path, policy=None, parent=None):
        return {"id": name, "host": host, "path_prefix": path, "http_policy": policy or {},
                "content": {"type": "direct", "status": 200, "body": name},
                **({"parent": parent} if parent else {})}

    config["http_policy"] = {"response_add_inherit": "merge", "response_add": [addition("http")],
                             "default_type": "application/x-http"}
    config["server_policies"] = {host: {"response_add": [addition("server")],
                                       "default_type": "application/x-server"}}
    config["routes"] = [route("default", "/default", {"default_type": "application/x-location"})]
    reference = ["add_header X-Order http; add_header_inherit merge; default_type application/x-http;",
                 f"server {{ listen 127.0.0.1:{port}; server_name {host};",
                 "add_header X-Order server; default_type application/x-server;",
                 "location /default { default_type application/x-location; return 200 default; }",
                 "location /nested { add_header X-Order nested; return 200 nested;"]
    expected = {"default": ("/default", ["server", "http"], "application/x-location")}
    for mode, local, headers in [
        ("merge", True, ["merge", "nested", "server", "http"]),
        ("on", True, ["on"]),
        ("off", True, ["off"]),
        ("inherit", False, ["nested", "server", "http"]),
        ("disabled", False, []),
    ]:
        path = f"/nested/{mode}"
        policy = {} if mode == "inherit" else {"response_add_inherit": "off" if mode == "disabled" else mode}
        if local:
            policy["response_add"] = [addition(mode)]
        config["routes"].append(route(mode, path, policy, "nested"))
        commands = [f"add_header_inherit {policy['response_add_inherit']};"] if policy else []
        if local:
            commands.append(f"add_header X-Order {mode};")
        reference.append(f"location {path} {{ {' '.join(commands)} return 200 {mode}; }}")
        expected[mode] = (path, headers, "application/x-server")
    reference += ["}", "}"]
    config["routes"].append(route("nested", "/nested", {"response_add": [addition("nested")]}))
    cases = [{"name": name, "target": path, "status": 200, "expected_body": name,
              "headers": ["x-order", "content-type"],
              "expected_headers": {"x-order": values, "content-type": [media_type]}}
             for name, (path, values, media_type) in expected.items()]
    server = f"server {{ listen 127.0.0.1:{port};"
    bad = [
        {"name": "reject-invalid-mode", "routes": [route("bad", "/bad", {"response_add_inherit": "append"})],
         "reference": server + " location /bad { add_header_inherit append; return 200 bad; } }",
         "error": {"nginx": "invalid value", "cauce": "invalid YAML"}},
        {"name": "reject-duplicate-mode", "routes": [{**route("bad", "/bad"), "http_policy": {
            "response_add_inherit": "merge"}}], "duplicate_cauce": "http_policy",
         "reference": server + " location /bad { add_header_inherit merge; add_header_inherit on; } }",
         "error": {"nginx": "directive is duplicate", "cauce": "invalid YAML"}},
    ]
    return "\n".join(reference), cases, bad


MODULES["ngx_http_headers_filter_module_scoped"] = scoped_headers


def compiled_map(config, port, _resources, _folder):
    # One HTTP context shared across all cases. Named variables are referenced
    # from three consumers, including a redirect after an internal rewrite.
    spec = {
        "source": "$host", "hostnames": True, "volatile": True, "default": "fallback",
        "entries": [{"key": "www.compat.test", "value": "exact"},
                    {"key": "*.compat.test", "value": "wide"},
                    {"key": "*.deep.compat.test", "value": "suffix"},
                    {"key": "www.*", "value": "prefix"},
                    {"key": ".group.test", "value": "shorthand"}],
    }
    config["maps"] = {"selected": spec}
    config["variables"] = {"choice": "${selected}"}
    config["routes"] = []

    def route(host, name, path, **policy):
        config["routes"].append({"host": host, "id": name, "path_prefix": path, **policy})

    for i, host in enumerate(("*.test", "www.compat.test", "www.other.test")):
        route(host, f"show-{i}", "/show", content={
            "type": "direct", "status": 200, "body_expression": "$choice|${uri}|$request_uri|$args",
        }, headers={"response_add": [{"name": "X-Choice", "value_expression": "${choice}"}]})
    route("www.compat.test", "entry", "/entry", action={"kind": "rewrite", "target": "/leave"})
    route("www.compat.test", "leave", "/leave", action={"kind": "redirect_expression", "status": 307,
        "target_expression": "/result/${choice}$uri?$args"},
        headers={"response_add": [{"name": "X-Original", "value_expression": "$request_uri"}]})
    reference = f"""
    map $host $choice {{
        hostnames;
        volatile;
        default fallback;
        www.compat.test exact;
        *.compat.test wide;
        *.deep.compat.test suffix;
        www.* prefix;
        .group.test shorthand;
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name *.test www.compat.test www.other.test;
        absolute_redirect off;
        location /show {{ add_header X-Choice $choice; return 200 "$choice|$uri|$request_uri|$args"; }}
        location /entry {{ rewrite ^ /leave last; }}
        location /leave {{ add_header X-Original $request_uri; return 307 /result/${{choice}}$uri?$args; }}
    }}
    """
    cases = [{"name": policy, "host": host, "target": "/show?key=1", "status": 200,
              "headers": ["x-choice"], "expected_headers": {"x-choice": [policy]},
              "expected_body": f"{policy}|/show|/show?key=1|key=1"}
             for policy, host in (
                 ("exact", "WWW.compat.test"), ("wide", "b.compat.test"), ("suffix", "www.deep.compat.test"),
                 ("prefix", "www.other.test"), ("shorthand", "group.test"), ("fallback", "none.test"),
             )]
    cases.append({"name": "redirect-after-rewrite", "host": "www.compat.test", "target": "/entry?key=1",
                  "status": 307, "compare_body": False, "headers": ["location", "x-original"],
                  "expected_headers": {"location": ["/result/exact/leave?key=1"], "x-original": ["/entry?key=1"]}})
    return reference, cases, []


MODULES["ngx_http_map_module"] = compiled_map


def pcre(config, port, _resources, _folder):
    host = "compat.test"

    def direct(route_id, selector, value, *, name=host, parent=None, insensitive=False, action=None):
        route = {"id": route_id, "host": name}
        if selector in ("prefix", "exact"):
            route.update(path_match=selector, path_prefix=value)
        else:
            route.update(path_match="regex_insensitive" if insensitive else "regex",
                         regex_engine="pcre2", path_pattern=value)
        if parent:
            route["parent"] = parent
        if action:
            route["action"] = action
        else:
            route["content"] = {"type": "direct", "status": 200, "body_expression": {
                "inner": "$word|$2", "target": "$request_uri|$uri|$args",
                "map": "$edition|$genre", "host": "$tenant",
            }.get(route_id, route_id)}
        return route

    same = r"^/nest/(?<word>[a-z]+)/(?i:\k<word>)-([a-z]+)$"
    entry = r"^/enter/(?<entry>[a-z]+)$"
    map_regex = r"^/map/(?<genre>[a-z]+)/\k<genre>$"
    regex_host = r"^(?<tenant>[a-z]+)\.customer\.test$"
    config["routes"] = [
        direct("inner", "regex", same, parent="outer", insensitive=True),
        direct("outer", "prefix", "/nest"),
        direct("enter", "regex", entry, action={
            "kind": "rewrite_expression", "target_expression": "/destination/${entry}"}),
        direct("target", "prefix", "/destination"),
        direct("map", "prefix", "/map"),
        direct("host", "exact", "/host", name="alias.test"),
    ]
    config["maps"] = {"edition": {"source": "$uri", "default": "none", "entries": [
        {"match": "regex", "key": map_regex, "value": "value-${genre}"},
        {"match": "regex", "key": "^/map/[a-z]+/[a-z]+$", "value": "other"},
        {"key": "/map/a/a", "value": "exact"},
    ]}}
    config["regex_server_names"] = [{"host": "alias.test", "pattern": regex_host}]
    reference = f"""
    map $uri $edition {{
        default none;
        "~{map_regex}" "value-${{genre}}";
        "~^/map/[a-z]+/[a-z]+$" other;
        /map/a/a exact;
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name {host};
        location /nest {{
            return 200 outer;
            location ~* "{same}" {{ return 200 "$word|$2"; }}
        }}
        location ~ "{entry}" {{ rewrite "{entry}" /destination/$entry last; }}
        location /destination {{ return 200 "$request_uri|$uri|$args"; }}
        location /map {{ return 200 "$edition|$genre"; }}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name alias.test "~{regex_host}";
        location = /host {{ return 200 "$tenant"; }}
    }}
    """
    cases = [
        ("nested-pcre-backreference", host, "/nest/Sample/sample-item", "Sample|item"),
        ("ordinary-regex-no-match", host, "/nest/sample/other-item", "outer"),
        ("named-substitution-and-query", host, "/enter/item?a=2", "/enter/item?a=2|/destination/item|a=2"),
        ("map-exact-before-regex", host, "/map/a/a", "exact|"),
        ("map-regex-and-capture", host, "/map/b/b", "value-b|b"),
        ("map-first-match-order", host, "/map/b/c", "other|"),
        ("regex-server-name", "alice.customer.test", "/host", "alice"),
        ("literal-server-precedence", "alias.test", "/host", ""),
    ]
    return reference, [{"name": name, "host": hostname, "target": target, "status": 200, "expected_body": body}
                       for name, hostname, target, body in cases], []


MODULES["ngx_http_pcre"] = pcre


def server_rewrite(config, port, _resources, _folder):
    host = "compat.test"
    config["server_rewrites"] = {host: {"kind": "rewrite", "pattern": "^/enter$", "target": "/private"}}
    config["routes"] = [
        {"id": "private", "host": host, "path_prefix": "/private", "internal": True,
         "action": {"kind": "rewrite", "target": "/finish"}},
        {"id": "finish", "host": host, "path_prefix": "/finish",
         "content": {"type": "direct", "status": 200, "body_expression": "$request_uri|$uri|$args"}},
    ]
    nginx = f"""
    server {{
        listen 127.0.0.1:{port};
        server_name {host};
        rewrite ^/enter$ /private last;
        location /private {{ internal; rewrite ^ /finish last; }}
        location /finish {{ return 200 "$request_uri|$uri|$args"; }}
    }}
    """
    return nginx, [
        {"name": "server-before-location", "target": "/enter?q=one", "status": 200,
         "expected_body": "/enter?q=one|/finish|q=one"},
        {"name": "external-guard", "target": "/private", "status": 404, "compare_body": False},
        {"name": "nonmatching-server-rewrite", "target": "/finish?q=two", "status": 200,
         "expected_body": "/finish?q=two|/finish|q=two"},
    ], []


MODULES["ngx_http_rewrite_module"] = server_rewrite


def unix_access_listener(config, resources):
    root = Path(__file__).resolve().parents[2]
    directory = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="ax-", dir=root / "work")))
    sockets = {engine: str(directory / engine[0]) for engine in ("cauce", "nginx")}
    config["unix_listeners"] = [{"path": sockets["cauce"], "mode": 0o660}]
    return f"listen unix:{sockets['nginx']};", sockets


def ordered_access(config, port, resources, folder):
    host = "compat.test"
    unix, sockets = unix_access_listener(config, resources)
    cauce_port = config["listen"].rsplit(":", 1)[1]
    config["listen"] = f"[::]:{cauce_port}"
    content = folder / "ordered-access-content"
    (content / "guard").mkdir(parents=True)
    for path in ("allow", "deny", "guard/inherited", "guard/override", "method", "method-inherit",
                 "composed", "ip6", "unix", "unix-allow", "mapped", "mapped-no-ipv4-rules"):
        (content / path).write_text("origin")

    def rule(action, network):
        return {"action": action, "network": network}

    def route(name, path, rules=None, parent=None, methods=None, **existing):
        result = {"id": name, "host": host, "path_prefix": path,
                  "content": {"type": "direct", "status": 200, "body": "origin"}, **existing}
        if parent:
            result["parent"] = parent
        if rules is not None or methods is not None:
            result["http_policy"] = {"access": {"rules": rules or [], "methods": methods or []}}
        return result

    trusted = {"X-Forwarded-For": "192.0.2.10"}
    allow = rule("allow", "192.0.2.0/24")
    deny = rule("deny", "all")
    permit = rule("allow", "all")
    config["http_policy"] = {"access": {"rules": [rule("deny", "unix:"), permit]}}
    config["server_policies"] = {host: {"access": {"rules": [permit]}}}
    config["real_ip"] = {"trusted_proxies": ["127.0.0.1/32"]}
    config["routes"] = [
        route("allow", "/allow", [allow, deny]),
        route("deny", "/deny", [deny, allow]),
        route("inherit", "/guard/inherited", parent="guard"),
        route("override", "/guard/override", [allow, deny], parent="guard"),
        route("guard", "/guard", [deny]),
        route("method", "/method", http_policy={"access": {"limit_except": {"methods": ["GET"], "rules": [deny]}}}),
        route("method-inherit", "/method-inherit", http_policy={"access": {
            "rules": [deny], "limit_except": {"methods": ["GET"]}}}),
        route("composed", "/composed", [permit], allow_clients=["192.0.2.0/24"]),
        route("ip6", "/ip6", [rule("allow", "2001:db8:1::/48"), deny]),
        route("unix", "/unix", [rule("deny", "unix:"), permit]),
        route("unix-allow", "/unix-allow", [rule("deny", "127.0.0.1"), rule("allow", "unix:"), deny]),
        route("mapped", "/mapped", [rule("deny", "::ffff:127.0.0.1"), rule("allow", "127.0.0.1"), deny]),
        route("mapped-no-ipv4-rules", "/mapped-no-ipv4-rules", [rule("deny", "::ffff:127.0.0.1")]),
        route("v6-direct", "/v6-direct", [rule("allow", "::1"), deny]),
        route("declined", "/declined", [rule("deny", "192.0.2.3")]),
        route("server-context", "/context"),
        route("http-context", "/context", host="other.test"),
    ]
    for name in ("v6-direct", "declined", "context"):
        (content / name).write_text("origin")
    server = f"server {{ listen [::]:{port} ipv6only=off; {unix} server_name {host};"
    main = f"""
      set_real_ip_from 127.0.0.1;
      real_ip_header X-Forwarded-For;
      root {json.dumps(str(content))};
      location = /allow {{ allow 192.0.2.0/24; deny all; }}
      location = /deny {{ deny all; allow 192.0.2.0/24; }}
      location /guard {{
        deny all;
        location = /guard/inherited {{}}
        location = /guard/override {{ allow 192.0.2.0/24; deny all; }}
      }}
      location = /method {{ limit_except GET {{ deny all; }} }}
      location = /method-inherit {{ deny all; limit_except GET {{ }} }}
      location = /composed {{ allow 192.0.2.0/24; deny all; }}
      location = /ip6 {{ allow 2001:db8:1::/48; deny all; }}
      location = /unix {{ deny unix:; allow all; }}
      location = /unix-allow {{ deny 127.0.0.1; allow unix:; deny all; }}
      location = /mapped {{ deny ::ffff:127.0.0.1; allow 127.0.0.1; deny all; }}
      location = /mapped-no-ipv4-rules {{ deny ::ffff:127.0.0.1; }}
      location = /v6-direct {{ allow ::1; deny all; }}
      location = /declined {{ deny 192.0.2.3; }}
      location = /context {{ }}
    }}"""
    other = f"server {{ listen [::]:{port}; {unix} server_name other.test; root {json.dumps(str(content))}; }}"
    reference = "deny unix:; allow all; " + server + " allow all; " + main + other
    cases = [
        {"name": "first-allow", "target": "/allow", "request_headers": trusted, "status": 200, "expected_body": "origin"},
        {"name": "first-deny", "target": "/deny", "request_headers": trusted, "status": 403, "compare_body": False},
        {"name": "inherited-denial", "target": "/guard/inherited", "request_headers": trusted,
         "status": 403, "compare_body": False},
        {"name": "replaced-denial", "target": "/guard/override", "request_headers": trusted,
         "status": 200, "expected_body": "origin"},
        {"name": "method-get", "target": "/method", "status": 200, "expected_body": "origin"},
        {"name": "method-head", "target": "/method", "method": "HEAD", "status": 200, "expected_body": ""},
        {"name": "method-post", "target": "/method", "method": "POST", "status": 403, "compare_body": False},
        {"name": "method-delete", "target": "/method", "method": "DELETE", "status": 403, "compare_body": False},
        {"name": "method-inherits-without-declaration", "target": "/method-inherit", "method": "POST",
         "status": 403, "compare_body": False},
        {"name": "v6-trusted", "target": "/ip6", "request_headers": {"X-Forwarded-For": "2001:db8:1::5"},
         "status": 200, "expected_body": "origin"},
        {"name": "v6-reject", "target": "/ip6", "request_headers": {"X-Forwarded-For": "2001:db8:2::5"},
         "status": 403, "compare_body": False},
        {"name": "unix-rule-inapplicable-to-ip", "target": "/unix", "status": 200, "expected_body": "origin"},
        {"name": "unix-first-deny", "target": "/unix", "unix_socket": sockets, "status": 403, "compare_body": False},
        {"name": "unix-first-allow", "target": "/unix-allow", "unix_socket": sockets,
         "request_headers": {"X-Forwarded-For": "127.0.0.1"}, "status": 200, "expected_body": "origin"},
        {"name": "mapped-prefers-ipv4-rules", "target": "/mapped", "status": 200, "expected_body": "origin"},
        {"name": "mapped-uses-ipv6-without-ipv4-rules", "target": "/mapped-no-ipv4-rules",
         "status": 403, "compare_body": False},
        {"name": "native-ipv6", "target": "/v6-direct", "connect_host": "::1", "status": 200, "expected_body": "origin"},
        {"name": "unmatched-list-declines", "target": "/declined", "status": 200, "expected_body": "origin"},
        {"name": "unix-http-context-inherited", "target": "/context", "host": "other.test",
         "unix_socket": sockets, "status": 403, "compare_body": False},
        {"name": "unix-server-context-replaces", "target": "/context", "unix_socket": sockets,
         "status": 200, "expected_body": "origin"},
        {"name": "legacy-composition-denied", "target": "/composed", "status": 403, "compare_body": False},
        {"name": "legacy-composition-allowed", "target": "/composed", "request_headers": trusted,
         "status": 200, "expected_body": "origin"},
        {"name": "unix-server-context-after-reload", "target": "/context", "unix_socket": sockets,
         "status": 403, "after_reload": True, "compare_body": False},
    ]
    next_config = {**config, "server_policies": {host: {"access": {"rules": [deny]}}}}
    return reference, cases, [
        {"name": "ordered-access-invalid-allow", "routes": [route("bad", "/bad", [rule("allow", "localhost")])],
         "reference": server + " location /bad { allow localhost; } }",
         "error": {"nginx": "invalid parameter", "cauce": "invalid YAML"}},
        {"name": "ordered-access-invalid-cidr", "routes": [route("bad", "/bad", [rule("deny", "127.0.0.1/33")])],
         "reference": server + " location /bad { deny 127.0.0.1/33; } }",
         "error": {"nginx": "invalid parameter", "cauce": "invalid YAML"}},
    ], ("deny unix:; allow all; " + server + " deny all; " + main + other, next_config)


MODULES["ngx_http_access_module_ordered"] = ordered_access


def default_type(config, port, _resources, folder):
    host = "compat.test"
    document = folder / "default-type-document"
    document.mkdir(parents=True)
    for name in ("inherit.unknown", "local.unknown", "known.html"):
        (document / name).write_text("payload")

    def route(name, path, policy=None):
        return {"id": name, "host": host, "path_match": "exact", "path_prefix": path,
                "http_policy": policy or {}, "content": {"type": "static", "root": str(document)}}

    config["http_policy"] = {"default_type": "application/x-http"}
    config["server_policies"] = {host: {"default_type": "application/x-server"}}
    config["routes"] = [route("inherit", "/inherit.unknown"),
                        route("explicit", "/local.unknown", {"default_type": "application/x-location"}),
                        route("known", "/known.html", {"default_type": "application/x-location"})]
    server = f"server {{ listen 127.0.0.1:{port}; server_name {host};"
    reference = "default_type application/x-http; " + server + f"""
      root {json.dumps(str(document))};
      default_type application/x-server;
      location = /inherit.unknown {{}}
      location = /local.unknown {{ default_type application/x-location; }}
      location = /known.html {{ default_type application/x-location; }}
    }}"""
    cases = [
        ("default-type-inherits", "/inherit.unknown", "application/x-server"),
        ("default-type-location", "/local.unknown", "application/x-location"),
        ("default-type-mime-map-priority", "/known.html", "text/html"),
    ]
    return reference, [{"name": name, "target": path, "status": 200, "expected_body": "payload",
                        "headers": ["content-type"], "expected_headers": {"content-type": [mime]}}
                       for name, path, mime in cases], [
        {"name": "reject-default-type-object", "routes": [route("bad", "/local.unknown",
                                                                {"default_type": {"invalid": True}})],
         "reference": server + " location / { default_type text/plain text/html; } }",
         "error": {"cauce": "invalid YAML", "nginx": "invalid number of arguments"}},
    ]


def map_registration(config, port, resources, folder):
    reference, cases, _ = compiled_map(config, port, resources, folder)
    invalid_map = {"source": "$uri", "entries": [{"key": "/x", "value": "one"}, {"key": "/x", "value": "two"}]}
    rejections = [
        {"name": "map-reject-duplicate-key", "routes": config["routes"],
         "proxy_edits": {"maps": {"selected": invalid_map}},
         "reference": f"map $uri $choice {{ /x one; /x two; }} server {{ listen 127.0.0.1:{port}; }}",
         "error": {"nginx": "conflicting parameter", "cauce": "duplicate map key"}},
        {"name": "map-reject-server-context", "routes": [{**config["routes"][0], "maps": {}}],
         "reference": f"server {{ listen 127.0.0.1:{port}; map $uri $choice {{ default one; }} }}",
         "error": {"nginx": "directive is not allowed here", "cauce": "invalid YAML"}},
    ]
    return reference, cases, rejections


PROOF_FIXTURES.update({
    "http-headers-inherit": scoped_headers,
    "http-core-default-type": default_type,
    "http-map": map_registration,
    "http-access-order": ordered_access,
})


def application_read_idle(protocol, config, port, resources, _folder, *, probe_flush_difference=False,
                          isolate_flush_controls=None, header_limit=False):
    import socketserver
    import struct
    import time
    from application.test_application import receive, record

    class Origin(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(3)
            if protocol == "fastcgi":
                if not receive(self.rfile):
                    return
                parameters = bytearray()
                while (item := receive(self.rfile)) and item[0] == 4 and item[1]:
                    parameters.extend(item[1])
                while (item := receive(self.rfile)) and item[0] == 5 and item[1]:
                    pass
            elif protocol == "scgi":
                length = bytearray()
                while (byte := self.rfile.read(1)).isdigit():
                    length.extend(byte)
                if byte != b":":
                    return
                parameters = self.rfile.read(int(length))
                self.rfile.read(1)
            else:
                prefix = self.rfile.read(4)
                if len(prefix) != 4:
                    return
                parameters = self.rfile.read(struct.unpack("<BHB", prefix)[1])

            prefix = b"payload" * (1300 if b"-buffered" in parameters else 1)
            other = b"X-Other: " + (b"x" * 1300 if header_limit else b"timed") + b"\r\n"
            chunks = (b"Status: 200 OK\r\n", f"Content-Length: {len(prefix) + 2}\r\n".encode(),
                      b"X-Origin: timed\r\n", other, b"\r\n", prefix, b"-1")
            pace = 0.12 if b"/fragmented" in parameters else 0.055
            initial_pause = 0.65 if b"/stalled" in parameters else pace
            try:
                for index, chunk in enumerate(chunks):
                    if index > 0:
                        pause = initial_pause if index == 1 else pace
                        if index == 6 and b"/body-stall" in parameters:
                            pause = 0.65
                        time.sleep(pause)
                    self.wfile.write(record(6, chunk) if protocol == "fastcgi" else chunk)
                if protocol == "fastcgi":
                    self.wfile.write(record(6) + record(3, bytes(8)))
            except (BrokenPipeError, ConnectionResetError):
                pass

    backend = resources.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin))
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    resources.callback(backend.shutdown)
    address = f"127.0.0.1:{backend.server_address[1]}"
    host = "compat.test"
    config["upstreams"] = [{"id": "timed", "address": address, "host": "origin.test",
                            "isolation": "fixture", "protocol": protocol, "connections": 4,
                            "idle_connections": 0, "failure_backoff_ms": 100}]
    config["server_policies"] = {host: {"upstream": {"read_idle_ms": "400ms", "read_idle_mode": "nginx_1_30_8"}}}
    application = ({"document_root": "/fixture", "script": "index.php", "script_name": "/index.php"}
                   if protocol == "fastcgi" else {})

    def route(name, policy=None):
        return {"id": name, "host": host, "path_prefix": f"/{name}", "path_match": "exact",
                "upstreams": ["timed"], "application": application,
                "http_policy": {"upstream": policy or {}}}

    if header_limit:
        config["http_policy"] = {"upstream": {"application_header_bytes": "2KiB"}}
        config["routes"] = [route("large"), route("small", {"application_header_bytes": "1KiB"})]
        start = f"server {{ listen 127.0.0.1:{port}; server_name {host}; "
        origin = f"{protocol}_pass {address}; {protocol}_param REQUEST_URI $request_uri;"
        reference = (f"{protocol}_buffer_size 2k; " + start +
                     f"location = /large {{ {origin} }} "
                     f"location = /small {{ {origin} {protocol}_buffer_size 1k; }} }}")
        return reference, [
            {"name": "large-inherited-header", "target": "/large", "status": 200, "expected_body": "payload-1"},
            {"name": "local-header-bound", "target": "/small", "status": 502, "compare_body": False},
        ], [
            {"name": "reject-malformed-header-size", "routes": [route("bad", {"application_header_bytes": "bad"})],
             "reference": start + f"location / {{ {origin} {protocol}_buffer_size bad; }} }}",
             "error": {"nginx": "invalid value", "cauce": "invalid YAML"}},
        ]

    buffered = "body-stall-buffered" if probe_flush_difference else "body-progress-buffered"
    config["routes"] = [route("progress"), route("stalled"), route("override", {"read_idle_ms": "1200ms"}),
                        route("stalled-override", {"read_idle_ms": "1200ms"}), route("fragmented"), route("body-stall"),
                        route(buffered, {"response_buffer": {
                            "mode": "progressive", "memory_bytes": "16KiB", "disk_bytes": 0,
                        }})]
    server = f"server {{ listen 127.0.0.1:{port}; server_name {host};"
    directive = f"{protocol}_read_timeout"
    location = f"{protocol}_pass {address}; {protocol}_param REQUEST_URI $request_uri; {protocol}_buffering off;"
    reference = server + f" {directive} 400ms;" + "".join(
        f"location = /{name} {{ {location} {override} }}"
        for name, override in [("progress", ""), ("stalled", ""),
                               ("override", f"{directive} 1200ms;"),
                               ("stalled-override", f"{directive} 1200ms;"), ("fragmented", ""), ("body-stall", "")])
    reference += (f"location = /{buffered} {{ {protocol}_pass {address};"
                  f" {protocol}_param REQUEST_URI $request_uri; {protocol}_buffering on;"
                  f" {protocol}_buffer_size 4k; {protocol}_buffers 4 4k; }} }}")
    if isolate_flush_controls:
        head, buffer, busy, write = isolate_flush_controls
        reference = (reference.replace(f"{protocol}_buffer_size 4k; {protocol}_buffers 4 4k;",
                                       f"{protocol}_buffer_size {head}k; {protocol}_buffers 6 {buffer}k;"
                                       f" {protocol}_busy_buffers_size {busy}k;"
                                       f" {protocol}_temp_file_write_size {write}k;"
                                       f" {protocol}_max_temp_file_size 0;"))
        return reference, [{"name": "progressive-body-stall", "target": f"/{buffered}", "status": 200,
                            "expected_body": "payload" * 1300, "truncated": True}], []
    return reference, [
        {"name": "inherited-progress", "target": "/progress", "status": 200, "expected_body": "payload-1"},
        {"name": "inherited-header-stall", "target": "/stalled", "status": 504, "compare_body": False},
        {"name": "partial-headers-expire", "target": "/fragmented", "status": 504, "compare_body": False},
        {"name": "partial-body-stall", "target": "/body-stall", "status": 200,
         "expected_body": "payload", "truncated": True},
        ({"name": "progressive-body-stall", "target": f"/{buffered}", "status": 200,
          "expected_body": "payload" * 1300, "truncated": True} if probe_flush_difference else
         {"name": "progressive-body-progress", "target": f"/{buffered}", "status": 200,
          "expected_body": "payload" * 1300 + "-1", "truncated": False}),
        {"name": "override-progress", "target": "/override", "status": 200, "expected_body": "payload-1"},
        {"name": "override-permits-slow-header", "target": "/stalled-override", "status": 200,
         "expected_body": "payload-1"},
    ], [
        {"name": "reject-duration", "routes": [route("bad", {"read_idle_ms": "invalid"})],
         "reference": server + f" location /bad {{ {location} {directive} invalid; }} }}",
         "error": {"cauce": "invalid YAML", "nginx": "invalid value"}},
    ]


for _protocol in ("fastcgi", "scgi", "uwsgi"):
    _fixture = partial(application_read_idle, _protocol)
    PROOF_FIXTURES[f"http-{_protocol}-read-idle"] = _fixture
    MODULES[f"ngx_http_{_protocol}_read_idle"] = _fixture
    MODULES[f"ngx_http_{_protocol}_buffered_flush_probe"] = partial(
        application_read_idle, _protocol, probe_flush_difference=True)
    _header_limit = partial(application_read_idle, _protocol, header_limit=True)
    PROOF_FIXTURES[f"http-{_protocol}-header-cap"] = _header_limit
    MODULES[f"ngx_http_{_protocol}_header_cap"] = _header_limit

from socket_keepalive import fixture as socket_keepalive_fixture

for _protocol in ("proxy", "fastcgi", "uwsgi", "scgi", "grpc"):
    _fixture = partial(socket_keepalive_fixture, _protocol)
    PROOF_FIXTURES[f"http-{_protocol}-socket-keepalive"] = _fixture
    MODULES[f"ngx_http_{_protocol}_socket_keepalive"] = _fixture


def error_pages(config, port, resources, _folder):
    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response_only(409)
            self.send_header("Content-Length", "8")
            self.end_headers()
            self.wfile.write(b"conflict")

        def log_message(self, *_):
            pass

    origin = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    resources.callback(origin.shutdown)
    address = f"127.0.0.1:{origin.server_port}"
    config["upstreams"] = [{
        "id": "error-origin", "address": address, "host": "error-origin.test",
        "isolation": "error-page", "connections": 1, "idle_connections": 0, "failure_backoff_ms": 100,
    }]

    def direct(name, path, status, policy=None, expression=None, **settings):
        content = {"type": "direct", "status": status}
        if expression:
            content["body_expression"] = expression
        return {"id": name, "host": "compat.test", "path_prefix": path,
                "content": content, "http_policy": policy or {}, **settings}

    def policy(codes, target, status=None):
        row = {"statuses": codes, "target": target}
        if status is not None:
            row["response_status"] = status
        return {"error_pages": [row]}

    expr = "$request_method|$uri|$args|$request_uri"
    named = direct("named", "", 200, expression=expr, path_match="named", path_pattern="receiver")
    named.pop("path_prefix")
    config["routes"] = [
        direct("uri", "/uri", 404, policy([404, 410], "/final?new=1", 201)),
        direct("named-entry", "/named", 404, policy([404], "@receiver", "destination")),
        direct("final", "/final", 200, expression=expr, internal=True),
        direct("preserve", "/preserve", 403, policy([403], "/final")),
        direct("external", "/external", 404, policy([404], "https://fixture.invalid/help", 307)),
        direct("default", "/default", 404),
        direct("explicit-error", "/with-explicit-error", 404, policy([404], "/explicit-error", 201)),
        direct("explicit-target", "/explicit-error", 409, expression="conflict", internal=True),
        direct("special-error", "/with-special-error", 404, policy([404], "/special-error", 201)),
        direct("special-target", "/special-error", 409, internal=True),
        direct("upstream-error", "/with-upstream-error", 404, policy([404], "/upstream-error", 201)),
        {"id": "upstream-target", "host": "compat.test", "path_prefix": "/upstream-error",
         "internal": True, "upstreams": ["error-origin"]},
        named,
    ]
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test;"
    reference = start + """
      location /uri { error_page 404 410 =201 /final?new=1; return 404; }
      location /named { error_page 404 = @receiver; return 404; }
      location /preserve { error_page 403 /final; return 403; }
      location /external { error_page 404 =307 https://fixture.invalid/help; return 404; }
      location /default { return 404; }
      location /final { internal; return 200 "EXPR"; }
      location @receiver { return 200 "EXPR"; }
      location /with-explicit-error { error_page 404 =201 /explicit-error; return 404; }
      location /explicit-error { internal; return 409 conflict; }
      location /with-special-error { error_page 404 =201 /special-error; return 404; }
      location /special-error { internal; return 409; }
      location /with-upstream-error { error_page 404 =201 /upstream-error; return 404; }
      location /upstream-error { internal; proxy_pass http://ORIGIN; }
    }""".replace("EXPR", expr).replace("ORIGIN", address)
    return reference, [
        {"name": "uri-converts-post", "target": "/uri?old=2", "method": "POST", "request_body": "fixture",
         "status": 201, "expected_body": "GET|/final|new=1|/uri?old=2"},
        {"name": "named-keeps-method-and-arguments", "target": "/named?old=2", "method": "POST",
         "request_body": "fixture", "status": 200, "expected_body": "POST|/named|old=2|/named?old=2"},
        {"name": "preserve-source-status", "target": "/preserve", "status": 403,
         "expected_body": "GET|/final||/preserve"},
        {"name": "absolute-redirect", "target": "/external", "status": 307, "compare_body": False,
         "headers": ["location"], "expected_headers": {"location": ["https://fixture.invalid/help"]}},
        {"name": "error-page-absent", "target": "/default", "status": 404, "compare_body": False},
        {"name": "explicit-error-representation", "target": "/with-explicit-error",
         "status": 201, "expected_body": "conflict"},
        {"name": "special-error-replaces-status", "target": "/with-special-error",
         "status": 409, "compare_body": False},
        {"name": "upstream-error-representation", "target": "/with-upstream-error",
         "status": 201, "expected_body": "conflict"},
        {"name": "head-stays-head", "target": "/uri", "method": "HEAD", "status": 201, "expected_body": ""},
    ], [
        {"name": "reject-source-code", "routes": [direct("bad", "/bad", 404, policy([200], "/final"))],
         "reference": start + "location /bad { error_page 200 /final; } }",
         "error": {"cauce": "invalid YAML configuration field", "nginx": "must be between 300 and 599"}},
    ]


def recursive_pages(config, port, _resources, _folder):
    def route(name, status, page=None, recursive=None):
        value = {"id": name, "host": "compat.test", "path_prefix": "/" + name,
                 "content": {"type": "direct", "status": status}}
        policy = {}
        if page:
            policy["error_pages"] = [{"statuses": [status], "target": page}]
        if recursive is not None:
            policy["recursive_error_pages"] = recursive
        value["http_policy"] = policy
        return value

    config["routes"] = [
        route("on", 404, "/step", True), route("off", 404, "/step", False),
        route("default", 404, "/step"), route("step", 403, "/land"),
        route("cycle", 404, "/cycle", True), route("land", 200),
    ]
    config["routes"][-1]["content"]["body"] = "landing"
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test;"
    reference = start + """
      location /on { recursive_error_pages on; error_page 404 /step; return 404; }
      location /off { recursive_error_pages off; error_page 404 /step; return 404; }
      location /default { error_page 404 /step; return 404; }
      location /step { error_page 403 /land; return 403; }
      location /cycle { recursive_error_pages on; error_page 404 /cycle; return 404; }
      location /land { return 200 landing; }
    }"""
    return reference, [
        {"name": "recursive-on", "target": "/on", "status": 403, "expected_body": "landing"},
        {"name": "explicit-off", "target": "/off", "status": 403, "compare_body": False},
        {"name": "default-off", "target": "/default", "status": 403, "compare_body": False},
        {"name": "loop-budget", "target": "/cycle", "status": 500, "compare_body": False},
    ], [
        {"name": "reject-flag", "routes": [route("bad", 404, recursive="later")],
         "reference": start + "location /bad { recursive_error_pages later; } }",
         "error": {"cauce": "invalid YAML configuration field", "nginx": "invalid value"}},
    ]


def authorization(config, port, resources, _folder, *, expression=False):
    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            authorization = self.headers.get("Authorization")
            if self.path == "/verify":
                status = {"Bearer allowed": 204, "Bearer denied": 403, "Bearer unavailable": 503}.get(authorization, 401)
                self.send_response_only(status)
                if status == 401:
                    self.send_header("WWW-Authenticate", 'Bearer realm="fixture"')
                    self.send_header("WWW-Authenticate", 'Basic realm="fallback"')
                elif status == 204:
                    self.send_header("X-Subject", "known")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = self.headers.get("X-Authorization-Subject", "no-assignment").encode()
            self.send_response_only(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            pass

    origin = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    resources.callback(origin.shutdown)
    address = f"127.0.0.1:{origin.server_port}"
    config["upstreams"] = [{"id": "backend", "address": address, "host": "origin.test",
                            "connections": 2, "idle_connections": 0, "isolation": "auth",
                            "failure_backoff_ms": 100}]
    request = {"target": "/verify", "forward_headers": ["Authorization"], "set": {"subject": "x-subject"}}
    assignment = "$upstream_http_x_subject"
    expected = "known"
    if expression:
        assignment = "${upstream_status}|${upstream_http_x_subject}|$sent_http_x_subject"
        request.pop("set")
        request["set_expression"] = {"subject": assignment}
        expected = "204|known|known"
    config["server_policies"] = {"compat.test": {"authentication": {"request": request}}}

    def route(name, **settings):
        return {"id": name, "host": "compat.test", "path_prefix": "/" + name,
                "upstreams": ["backend"], **settings}

    disabled = {"authentication": {"request": False}}
    config["routes"] = [
        route("protected", headers={"request_set_expression": {"X-Authorization-Subject": "$subject"}}),
        route("verify", internal=True, http_policy=disabled,
              headers={"response_add": [{"name": "X-Observed", "value": "transformed", "always": True}]}),
        route("open", http_policy=disabled),
    ]
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test;"
    reference = start + f"""
      auth_request /verify;
      location /protected {{
        auth_request_set $subject "{assignment}";
        proxy_set_header X-Authorization-Subject $subject;
        proxy_pass http://{address};
      }}
      location /verify {{
        internal;
        auth_request off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        add_header X-Observed transformed always;
        proxy_pass http://{address};
      }}
      location /open {{ auth_request off; proxy_pass http://{address}; }}
    }}"""
    return reference, [
        {"name": "inherited-success-with-assignment", "target": "/protected", "status": 200,
         "request_headers": {"Authorization": "Bearer allowed", "X-Authorization-Subject": "client"},
         "expected_body": expected},
        {"name": "challenge", "target": "/protected", "status": 401, "compare_body": False,
         "headers": ["www-authenticate"], "expected_headers": {
             "www-authenticate": ['Bearer realm="fixture"', 'Basic realm="fallback"']}},
        {"name": "denial", "target": "/protected", "status": 403, "compare_body": False,
         "request_headers": {"Authorization": "Bearer denied"}},
        {"name": "service-failure", "target": "/protected", "status": 500, "compare_body": False,
         "request_headers": {"Authorization": "Bearer unavailable"}},
        {"name": "protected-auth-target", "target": "/verify", "status": 404, "compare_body": False},
        {"name": "explicit-off", "target": "/open", "status": 200, "expected_body": "no-assignment"},
    ], [
        {"name": "reject-empty-target", "routes": [route("bad", http_policy={"authentication": {"request": {"target": ""}}})],
         "reference": start + "location /bad { auth_request; } }",
         "error": {"cauce": "invalid YAML configuration field", "nginx": "invalid number of arguments"}},
    ]


PROOF_FIXTURES.update({
    "http-error-pages": error_pages,
    "http-recursive-error-pages": recursive_pages,
    "http-authorization-subrequest": authorization,
    "http-authorization-assignment": partial(authorization, expression=True),
})

MODULES["ngx_http_auth_request_assignment"] = PROOF_FIXTURES["http-authorization-assignment"]
MODULES["ngx_http_auth_request_module"] = authorization


def addition(config, port, _resources, _folder, mode):
    directive = {"before": "add_before_body", "after": "add_after_body", "types": "addition_types"}[mode]
    prepending = mode != "after"

    def route(name, status=200, body="body", mime="text/html", **settings):
        return {"id": name, "host": "compat.test", "path_prefix": "/" + name,
                "content": {"type": "direct", "status": status, "body": body, "content_type": mime},
                **settings}

    positions = "before" if prepending else "after"
    primary = "piecebody" if prepending else "bodypiece"
    fragment = {positions: "/fragment"}
    alternate = {**fragment, "types": ["text/plain"]}
    config["routes"] = [
        route("selected", http_policy={"addition": fragment}),
        route("skipped", mime="text/plain", http_policy={"addition": fragment}),
        route("overridden", mime="text/plain", http_policy={"addition": alternate}),
        route("missing", 404, http_policy={"addition": fragment}),
        route("fragment", body="piece", internal=True),
        route("nested", mime="text/plain", path_match="literal_prefix", http_policy={
            "addition": {"before": "/prefix", "after": "/suffix", "types": ["text/plain"]},
        }),
        route("inherited", mime="text/plain", path_prefix="/nested/child", parent="nested"),
        route("no-before", mime="text/plain", path_prefix="/nested/no-before", parent="nested",
              http_policy={"addition": {"inherit": True, "before": False}}),
        route("no-after", mime="text/plain", path_prefix="/nested/no-after", parent="nested",
              http_policy={"addition": {"inherit": True, "after": False}}),
        route("types", mime="text/plain", path_prefix="/nested/types", parent="nested",
              http_policy={"addition": {"inherit": True, "types": ["application/json"]}}),
        route("prefix", body="front", internal=True),
        route("suffix", body="back", internal=True),
    ]
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test;"
    target = "add_before_body /fragment;" if prepending else "add_after_body /fragment;"
    reference = start + f"""
      location /selected {{ default_type text/html; {target} return 200 body; }}
      location /skipped {{ default_type text/plain; {target} return 200 body; }}
      location /overridden {{ default_type text/plain; {target} addition_types text/plain; return 200 body; }}
      location /missing {{ default_type text/html; {target} return 404; }}
      location /fragment {{ internal; return 200 piece; }}
      location /nested {{
        add_before_body /prefix;
        add_after_body /suffix;
        addition_types text/plain;
        default_type text/plain;
        location /nested/child {{ return 200 body; }}
        location /nested/no-before {{ add_before_body ""; return 200 body; }}
        location /nested/no-after {{ add_after_body ""; return 200 body; }}
        location /nested/types {{ addition_types application/json; return 200 body; }}
      }}
      location /prefix {{ internal; return 200 front; }}
      location /suffix {{ internal; return 200 back; }}
    }}"""
    cases = [
        {"name": "html-default", "target": "/selected", "status": 200, "expected_body": primary,
         "headers": ["content-length"], "expected_headers": {"content-length": []}},
        {"name": "unselected-type", "target": "/skipped", "status": 200, "expected_body": "body"},
        {"name": "explicit-type", "target": "/overridden", "status": 200, "expected_body": primary},
        {"name": "skip-error-response", "target": "/missing", "status": 404, "compare_body": False},
        {"name": "protect-fragment", "target": "/fragment", "status": 404, "compare_body": False},
        {"name": "head-without-fragment", "target": "/selected", "method": "HEAD", "status": 200,
         "expected_body": ""},
    ]
    for name, path, expected in (
        ("inherit-targets-and-type", "child", "frontbodyback"),
        ("clear-before-only", "no-before", "bodyback"),
        ("clear-after-only", "no-after", "frontbody"),
        ("replace-only-media-types", "types", "body"),
    ):
        cases.append({"name": name, "target": "/nested/" + path, "status": 200, "expected_body": expected})
    bad = {**fragment, "types": []} if mode == "types" else {positions: ""}
    return reference, cases, [
        {"name": "reject-empty-argument", "routes": [route("bad", http_policy={"addition": bad})],
         "reference": start + f" location /bad {{ {directive}; }} }}",
         "error": {"cauce": "invalid YAML configuration field", "nginx": "invalid number of arguments"}},
    ]


for _position in ("before", "after", "types"):
    PROOF_FIXTURES[f"http-addition-{_position}"] = partial(addition, mode=_position)


# Wire contract from ngx_http_empty_gif_module, checked independently of
# Cauce's response representation.
GIF_BODY = "R0lGODlhAQABAIABAAAAAP///yH5BAEAAAEALAAAAAABAAEAAAICTAEAOw=="
GIF_MODIFIED = "Mon, 28 Sep 1970 06:00:00 GMT"
GIF_EARLIER = "Mon, 28 Sep 1970 05:59:59 GMT"
GIF_LATER = "Mon, 28 Sep 1970 06:00:01 GMT"


def gif_visit(name, target="/pixel", method="GET", headers=None, status=200, **stimulus):
    side = {"name": name, "target": target, "method": method,
            "status": status, "request_headers": headers or {}, **stimulus}
    if status in (200, 304):
        side["headers"] = ["content-type", "content-length", "last-modified", "etag", "accept-ranges"]
        side["expected_headers"] = dict.fromkeys(side["headers"], [])
        side["expected_headers"]["last-modified"] = [GIF_MODIFIED]
        if status == 200:
            side["expected_headers"].update({"content-type": ["image/gif"], "content-length": ["43"]})
            if method != "HEAD":
                side["expected_body_base64"] = GIF_BODY
            else:
                side["expected_body"] = ""
        else:
            side["expected_body"] = ""
    else:
        side["compare_body"] = False
    return side


def gif_route(name, path, **settings):
    return {"id": name, "host": "compat.test", "path_match": "exact",
            "path_prefix": path, "content": {"type": "empty_gif"}, **settings}


def empty_gif(config, port, _resources, _folder):
    config["routes"] = [
        gif_route("pixel", "/pixel"),
        gif_route("before", "/before", content={"type": "empty_gif", "if_modified_since": "before"}),
        gif_route("off", "/off", content={"type": "empty_gif", "if_modified_since": "off"}),
        gif_route("ordinary", "/ordinary", content={"type": "direct", "status": 200, "body": "plain"}),
    ]
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test;"
    reference = start + """
        location = /pixel { empty_gif; }
        location = /before { empty_gif; if_modified_since before; }
        location = /off { empty_gif; if_modified_since off; }
        location = /ordinary { return 200 plain; }
    }"""
    cases = [
        gif_visit("get-exact-bytes"),
        gif_visit("head-representation-headers", method="HEAD"),
        gif_visit("post-rejected", method="POST", status=405, request_body="ignored"),
        gif_visit("options-rejected", method="OPTIONS", status=405),
        gif_visit("range-ignored", headers={"Range": "bytes=1-2"}),
        gif_visit("exact-date", headers={"If-Modified-Since": GIF_MODIFIED}, status=304),
        gif_visit("later-date-default", headers={"If-Modified-Since": GIF_LATER}),
        gif_visit("invalid-modified", headers={"If-Modified-Since": "invalid"}),
        gif_visit("earlier-unmodified", headers={"If-Unmodified-Since": GIF_EARLIER}, status=412),
        gif_visit("equal-unmodified", headers={"If-Unmodified-Since": GIF_MODIFIED}),
        gif_visit("invalid-unmodified", headers={"If-Unmodified-Since": "invalid"}, status=412),
        gif_visit("match-wildcard", headers={"If-Match": "*"}),
        gif_visit("match-without-etag", headers={"If-Match": '"missing"'}, status=412),
        gif_visit("none-match-wildcard", headers={"If-None-Match": "*"}, status=304),
        gif_visit("none-match-without-etag", headers={"If-None-Match": '"missing"'}),
        gif_visit("both-preconditions", headers={"If-None-Match": "*", "If-Modified-Since": GIF_EARLIER}),
        gif_visit("before-mode", "/before", headers={"If-Modified-Since": GIF_LATER}, status=304),
        gif_visit("off-mode", "/off", headers={"If-Modified-Since": GIF_MODIFIED}),
        {"name": "unconfigured", "target": "/ordinary", "status": 200, "expected_body": "plain"},
    ]
    rejections = []
    for name, statement, diagnostic in (
        ("invalid-arity", start + "location / { empty_gif on; } }", "invalid number of arguments"),
        ("invalid-server-context", start + "empty_gif; }", "directive is not allowed here"),
        ("invalid-http-context", "empty_gif; " + reference, "directive is not allowed here"),
    ):
        if name == "invalid-arity":
            invalid = gif_route("invalid", "/pixel", content={"type": "empty_gif", "enabled": True})
            overrides = {}
        elif name == "invalid-http-context":
            invalid = config["routes"][0]
            overrides = {"http_policy": {"empty_gif": True}}
        else:
            invalid = config["routes"][0]
            overrides = {"server_policies": {"compat.test": {"empty_gif": True}}}
        rejections.append({"name": name, "routes": [invalid], "proxy_edits": overrides,
                           "reference": statement,
                           "error": {"cauce": "invalid YAML", "nginx": diagnostic}})
    return reference, cases, rejections


def empty_gif_interaction(config, port, _resources, folder):
    root = folder / "site"
    (root / "group").mkdir(parents=True)
    (root / "group/plain").write_text("static-child")
    config["routes"] = [
        gif_route("parent", "/group", path_match="literal_prefix",
                  http_policy={"response_add": [{"name": "x-fixture", "value": "inherited"}]}),
        {"id": "child", "host": "compat.test", "path_prefix": "/group/plain", "path_match": "exact",
         "parent": "parent", "content": {"type": "static", "root": str(root)}},
        gif_route("gif-child", "/group/pixel", parent="parent"),
        gif_route("private", "/private", internal=True),
        gif_route("denied", "/deny", http_policy={"access": {"rules": [{"action": "deny", "network": "all"}]}}),
        gif_route("fallback", "/fallback", http_policy={"error_pages": [
            {"statuses": [405], "target": "/private", "response_status": 200}]}),
    ]
    updated = {**config, "routes": [*config["routes"],
                                    gif_route("new", "/new")]}
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test; root {root};"
    locations = """
        location /group {
            empty_gif;
            add_header x-fixture inherited;
            location = /group/plain {}
            location = /group/pixel { empty_gif; }
        }
        location = /private { internal; empty_gif; }
        location = /deny { deny all; empty_gif; }
        location = /fallback { error_page 405 =200 /private; empty_gif; }
    """
    cases = [
        gif_visit("inherited-non-content-policy", "/group/pixel"),
        {"name": "child-static", "target": "/group/plain", "status": 200, "expected_body": "static-child"},
        gif_visit("external-denied", "/private", status=404),
        gif_visit("address-denied", "/deny", status=403),
        gif_visit("error-page-converts-method", "/fallback", method="POST", request_body="discard"),
        gif_visit("before-reload", "/group"),
        gif_visit("new-location-after-reload", "/new", after_reload=True),
    ]
    cases[0]["headers"].append("x-fixture")
    cases[0]["expected_headers"]["x-fixture"] = ["inherited"]
    # The original POST becomes a GET on the destination.
    cases[4]["expected_body_base64"] = GIF_BODY
    return start + locations + "}", cases, [], (start + locations + "location = /new { empty_gif; }}", updated)


PROOF_FIXTURES.update({"http-empty-gif": empty_gif, "module-empty-gif": empty_gif_interaction})
MODULES.update({"ngx_http_empty_gif_module": empty_gif, "ngx_http_empty_gif_interaction": empty_gif_interaction})


def directory_selection(config, port, _resources, folder, random_index=False):
    root = folder / "root"
    for directory in ("inherited", "override", "dynamic", "empty", "random", "off"):
        (root / directory).mkdir(parents=True)
    for name, data in (("inherited/home.html", "disk"), ("override/special.html", "chosen"),
                       ("dynamic/en.html", "english"), ("random/entry.txt", "random"),
                       ("random/.hidden", "hidden"), ("off/home.html", "off-home")):
        (root / name).write_text(data)
    (root / "random/subdir").mkdir()
    (root / "alias-target").mkdir()
    (root / "alias-target/home.html").write_text("confined alias index")
    content = {"type": "static", "root": str(root)}

    def target(name, path, body, *, internal=False, expression=False):
        item = {"type": "direct", "status": 200, "body_expression" if expression else "body": body}
        return gif_route(name, path, content=item, internal=internal)

    config["http_policy"] = {"index": ["missing.html", "home.html"]}
    config["routes"] = [
        gif_route("base", "/", content=content, path_match="literal_prefix"),
        gif_route("override", "/override/", content=content, path_match="literal_prefix",
                  http_policy={"index": ["special.html"]}, parent="base"),
        gif_route("dynamic", "/dynamic/", content=content, path_match="literal_prefix",
                  http_policy={"index": ["${args}.html"]}, parent="base"),
        gif_route("absolute", "/absolute/", content=content, path_match="literal_prefix",
                  http_policy={"index": ["/target"]}, parent="base"),
        gif_route("aliased", "/aliased/", content={"type":"static","alias":str(root/"alias-target")+"/"},
                  path_match="literal_prefix", parent="base"),
        target("home", "/inherited/home.html", "$request_method|$uri|$args",
               expression=True, internal=True),
        target("target", "/target", "absolute|$args", expression=True, internal=True),
    ]
    locations = """
        location = /inherited/home.html { internal; return 200 "$request_method|$uri|$args"; }
        location = /target { internal; return 200 "absolute|$args"; }
        location /override/ { index special.html; }
        location /dynamic/ { index ${args}.html; }
        location /absolute/ { index /target; }
    """
    if random_index:
        config["routes"][0]["http_policy"] = {"random_index": True}
        config["routes"].extend([
            gif_route("off", "/off/", content=content, path_match="literal_prefix",
                      http_policy={"random_index": False}, parent="base"),
            target("picked", "/random/entry.txt", "$uri|$args", internal=True, expression=True),
        ])
        locations += """
            location / {
                random_index on;
                location /off/ { random_index off; }
            }
            location = /random/entry.txt { internal; return 200 "$uri|$args"; }
        """
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test; root {root};"
    locations += f"location /aliased/ {{ alias {root}/alias-target/; }}"
    reference = "index missing.html home.html; " + start + locations + "}"
    def visit(name, path, body, **stimulus):
        return {"name": name, "target": path, "status": 200, "expected_body": body, **stimulus}

    if random_index:
        cases = [visit("pick-only-eligible", "/random/?trace=3", "/random/entry.txt|trace=3"),
                 visit("head", "/random/", "", method="HEAD"),
                 visit("off-inherited-index", "/off/", "off-home"),
                 {"name": "reject-external-selected-location", "target": "/random/entry.txt",
                  "status": 404, "compare_body": False}]
        invalid = gif_route("invalid", "/", content=content, http_policy={"random_index": "later"})
        rejected = {"name": "invalid-flag", "routes": [invalid],
                    "reference": start + "location / { random_index later; } }",
                    "error": {"nginx": "invalid value", "cauce": "invalid YAML"}}
        bad_context = {"name":"invalid-server-context","routes":[config["routes"][0]],
                       "proxy_edits":{"server_policies":{"compat.test":{"random_index":True}}},
                       "reference":start + "random_index on; }",
                       "error":{"nginx":"directive is not allowed here","cauce":"random_index"}}
    else:
        cases = [visit("inherit-http-order", "/inherited/?kept=1", "GET|/inherited/home.html|kept=1"),
                 visit("keep-post", "/inherited/", "POST|/inherited/home.html|", method="POST",
                       request_body="unused"),
                 visit("replace-default", "/override/", "chosen"),
                 visit("expand-relative", "/dynamic/?en", "english"),
                 visit("absolute-without-source-directory", "/absolute/?kept=1", "absolute|kept=1"),
                 visit("head", "/inherited/", "", method="HEAD"),
                 visit("confined-alias-reselection", "/aliased/", "confined alias index"),
                 {"name": "empty-directory", "target": "/empty/", "status": 403, "compare_body": False},
                 {"name": "reject-external-selected-location", "target": "/inherited/home.html",
                  "status": 404, "compare_body": False}]
        invalid = gif_route("invalid", "/", content=content, http_policy={"index": []})
        rejected = {"name": "invalid-arity", "routes": [invalid],
                    "reference": start + "location / { index; } }",
                    "error": {"nginx": "invalid number of arguments", "cauce": "invalid bounded index"}}
    return reference, cases, [rejected, bad_context] if random_index else [rejected]


def directory_listing(config, port, _resources, folder, mode, variant=None):
    import os

    root = folder / "root"
    data = root / "data"
    (data / "subdir").mkdir(parents=True)
    for name, size in (("z.txt", 10240), ("a.txt", 2), ("a&b.txt", 3), ("small.txt", 1600), (".hidden", 1)):
        (data / name).write_bytes(b"x" * size)
    for item in data.iterdir():
        os.utime(item, (1_700_000_000, 1_700_000_000))
    content = {"type": "static", "alias": str(data) + "/", "index": []}
    config["http_policy"] = {"autoindex": {"enabled": True}}
    settings = {} if variant else {"exact_size": False, "format": mode}
    if variant == "localtime":
        settings = {"localtime": True}
    config["server_policies"] = {"compat.test": {"autoindex": settings}}
    config["routes"] = [
        gif_route("listing", "/listing/", content=content, path_match="literal_prefix"),
        gif_route("off", "/off/", content=content, path_match="literal_prefix",
                  http_policy={"autoindex": {"enabled": False}}),
    ]
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test;"
    directive = {"enable": "", "exact": "", "localtime": "autoindex_localtime on;"}.get(
        variant, f"autoindex_format {mode}; autoindex_exact_size off;"
    )
    reference = "autoindex on; " + start + f"""
        {directive}
        location /listing/ {{ alias {data}/; }}
        location /off/ {{ alias {data}/; autoindex off; }}
    }}"""
    media_type = {"html": "text/html", "xml": "text/xml; charset=utf-8", "json": "application/json",
                  "jsonp": "application/javascript"}[mode]

    def listed(name, target, content_type, **stimulus):
        return {"name": name, "target": target, "status": 200, "headers": ["content-type"],
                "expected_headers": {"content-type": [content_type]}, **stimulus}

    suffix = "?callback=client.receive" if mode == "jsonp" else ""
    cases = [
        listed("ordered-metadata", "/listing/" + suffix, media_type),
        listed("head", "/listing/" + suffix, media_type, method="HEAD", expected_body=""),
        {"name": "explicit-disable", "target": "/off/", "status": 403, "compare_body": False},
    ]
    if mode == "jsonp":
        cases.extend([
            listed("empty-callback-becomes-json", "/listing/", "application/json"),
            {"name": "invalid-callback", "target": "/listing/?callback=f%28x%29", "status": 400,
             "compare_body": False},
        ])
    field = {"enable": "enabled", "exact": "exact_size", "localtime": "localtime"}.get(variant, "format")
    name = "autoindex" if field == "enabled" else "autoindex_" + field
    invalid = gif_route("invalid", "/", content={"type": "static", "root": str(root)},
                        http_policy={"autoindex": {field: "invalid"}})
    rejections = [{"name": "invalid-" + field, "routes": [invalid],
                   "reference": start + f"location / {{ {name} invalid; }} }}",
                   "error": {"nginx": "invalid value", "cauce": "invalid YAML"}}]
    return reference, cases, rejections


PROOF_FIXTURES.update({
    "http-index": directory_selection,
    "http-random-index": partial(directory_selection, random_index=True),
    **{f"http-autoindex-{mode}": partial(directory_listing, mode=mode)
       for mode in ("html", "xml", "json", "jsonp")},
    "http-autoindex-enable": partial(directory_listing, mode="html", variant="enable"),
    "http-autoindex-exact": partial(directory_listing, mode="html", variant="exact"),
    "http-autoindex-localtime": partial(directory_listing, mode="html", variant="localtime"),
})
MODULES.update({f"ngx_{name.replace('-', '_')}": fixture for name, fixture in PROOF_FIXTURES.items()
                if name in {"http-index", "http-random-index"} or name.startswith("http-autoindex-")})


def access_interaction(config, port, resources, folder):
    unix, sockets = unix_access_listener(config, resources)
    base = f"server {{ listen 127.0.0.1:{port}; {unix} server_name compat.test;"
    config["http_policy"] = {"access": {"rules": [{"action": "deny", "network": "all"}]}}
    permit = {"action": "allow", "network": "all"}
    config["server_policies"] = {"compat.test": {"access": {"rules": [
        {"action": "allow", "network": "127.0.0.1"}, {"action": "allow", "network": "unix:"},
        {"action": "deny", "network": "all"}]}}}
    config["routes"] = [
        gif_route("inherited", "/inherited"),
        gif_route("any", "/any", http_policy={
            "access": {"rules": [{"action": "deny", "network": "all"}]},
            "authentication": {"satisfy": "any", "request": {"target": "/permit"}},
        }),
        gif_route("all", "/all", http_policy={
            "access": {"rules": [{"action": "deny", "network": "all"}]},
            "authentication": {"satisfy": "all", "request": {"target": "/permit"}},
        }),
        gif_route("permit", "/permit", internal=True, http_policy={"access": {"rules": [permit]}},
                  content={"type": "direct", "status": 204, "body": ""}),
        gif_route("http-inherited", "/inherited", host="other.test"),
    ]
    locations = """
      location = /inherited { empty_gif; }
      location = /any { deny all; satisfy any; auth_request /permit; empty_gif; }
      location = /all { deny all; satisfy all; auth_request /permit; empty_gif; }
      location = /permit { internal; return 204; }
    }"""
    other = f"server {{ listen 127.0.0.1:{port}; {unix} server_name other.test; location / {{ empty_gif; }} }}"
    reference = "deny all; " + base + " allow 127.0.0.1; allow unix:; deny all;" + locations + other
    next_config = {**config, "server_policies": {"compat.test": {"access": {"rules": [
        {"action": "deny", "network": "all"}]}}}}
    return reference, [
        {"name": "server-overrides-http", "target": "/inherited", "status": 200, "expected_body_base64": GIF_BODY},
        {"name": "http-default-denies", "target": "/inherited", "host": "other.test", "status": 403, "compare_body": False},
        {"name": "unix-server-overrides-http", "target": "/inherited", "unix_socket": sockets,
         "status": 200, "expected_body_base64": GIF_BODY},
        {"name": "satisfy-any-authorized", "target": "/any", "status": 200, "expected_body_base64": GIF_BODY},
        {"name": "satisfy-all-denied", "target": "/all", "status": 403, "compare_body": False},
        {"name": "unix-satisfy-any-authorized", "target": "/any", "unix_socket": sockets,
         "status": 200, "expected_body_base64": GIF_BODY},
        {"name": "unix-satisfy-all-denied", "target": "/all", "unix_socket": sockets,
         "status": 403, "compare_body": False},
        {"name": "child-remains-internal", "target": "/permit", "status": 404, "compare_body": False},
        {"name": "server-denies-after-reload", "target": "/inherited", "status": 403,
         "after_reload": True, "compare_body": False},
        {"name": "unix-server-denies-after-reload", "target": "/inherited", "unix_socket": sockets,
         "status": 403, "after_reload": True, "compare_body": False},
    ], [], ("deny all; " + base + " deny all;" + locations + other, next_config)


PROOF_FIXTURES["module-access-tcp"] = access_interaction
MODULES["ngx_http_access_module_toplevel"] = access_interaction


def access_child_difference(config, port, _resources, _folder):
    config["routes"] = [
        gif_route("parent", "/parent", http_policy={"authentication": {"request": {"target": "/child"}}}),
        gif_route("child", "/child", internal=True, http_policy={
            "access": {"rules": [{"action": "deny", "network": "all"}]},
        }),
    ]
    reference = f"""
      server {{
        listen 127.0.0.1:{port};
        server_name compat.test;
        location = /parent {{ auth_request /child; empty_gif; }}
        location = /child {{ internal; deny all; empty_gif; }}
      }}
    """
    return reference, [{"name": "access-runs-on-cauce-authorization-child", "target": "/parent",
                        "status": 200, "compare_body": False}], []


MODULES["ngx_http_access_module_native_difference"] = access_child_difference


def response_fields(config, port, _resources, _folder, *, kind):
    config["http2"] = {**config.get("http2", {}), "enabled": True}
    start = f"server {{ listen 127.0.0.1:{port}; http2 on; server_name compat.test;"
    def route(name, *, parent=None, policy=None, status=200):
        entry = gif_route(name, "/" + name, content={"type": "direct", "status": status, "body": "response"})
        if parent:
            entry["parent"] = parent
        if policy:
            entry["http_policy"] = policy
        return entry

    def case(name, path, fields, **options):
        return {"name": name, "target": "/" + path, "status": 200, "expected_body": "response",
                "headers": list(fields), "expected_headers": fields, **options}

    if kind == "expires":
        config["http_policy"] = {"expires": "epoch"}
        config["routes"] = [
            route("epoch"), route("max", policy={"expires":"max"}),
            route("off", policy={"expires":"off"}), route("failure", status=418),
        ]
        reference = "expires epoch; " + start + """
          location = /epoch { return 200 response; }
          location = /max { expires max; return 200 response; }
          location = /off { expires off; return 200 response; }
          location = /failure { return 418 response; }
        }"""
        return reference, [
            case("inherit-epoch", "epoch", {"cache-control":["no-cache"], "expires":["Thu, 01 Jan 1970 00:00:01 GMT"]}),
            case("replace-with-max", "max", {"cache-control":["max-age=315360000"], "expires":["Thu, 31 Dec 2037 23:55:55 GMT"]}),
            case("turn-off", "off", {"cache-control":[], "expires":[]}),
            {"name":"status-gate", "target":"/failure", "status":418, "compare_body":False,
             "headers":["cache-control","expires"], "expected_headers":{"cache-control":[], "expires":[]}},
        ], [{"name":"reject-expiry", "routes":[route("bad", policy={"expires":"wrong"})],
             "reference":start + "location = /bad { expires wrong; } }",
             "error":{"nginx":"invalid value", "cauce":"invalid YAML"}}]

    trailer = kind == "trailer"
    field = "response_trailers" if trailer else "response_add"
    directive = "add_trailer" if trailer else "add_header"
    config["http_policy"] = {field:[{"name":"X-Inherited","value":"global"}]}
    local = [{ "name":"X-Dynamic", "value_expression":"$uri"},
             { "name":"X-Dynamic", "value":""}]
    config["routes"] = [
        route("inherit"),
        route("merge", policy={field:local, field+"_inherit":"merge"}),
        route("off", policy={field+"_inherit":"off"}),
        route("failure", status=418, policy={field:[
            {"name":"X-Withheld","value":"absent"}, {"name":"X-Always","value":"present","always":True}]}),
    ]
    reference = f"{directive} X-Inherited global; " + start + f"""
        location = /inherit {{ return 200 response; }}
        location = /merge {{
            {directive}_inherit merge;
            {directive} X-Dynamic $uri;
            {directive} X-Dynamic "";
            return 200 response;
        }}
        location = /off {{ {directive}_inherit off; return 200 response; }}
        location = /failure {{ {directive} X-Withheld absent; {directive} X-Always present always; return 418 response; }}
    }}"""
    cases = []
    for name, path, fields in (
        ("inherit-global","inherit",{"x-inherited":["global"]}),
        ("merge-dynamic-and-empty","merge",{"x-dynamic":["/merge"],"x-inherited":["global"]}),
        ("inherit-off","off",{"x-inherited":[]}),
        ("always-on-error","failure",{"x-withheld":[],"x-always":["present"]}),
    ):
        row = case(name, path, fields)
        if path == "failure":
            row.update(status=418, compare_body=False)
            row.pop("expected_body")
        if trailer:
            row.update(headers=[], expected_headers={}, trailers=list(fields), expected_trailers=fields,
                       wire_h2="proxy", host="compat.test")
        cases.append(row)
    if trailer:
        cases.append({"name":"http1-trailer-framing","target":"/inherit","status":200,"expected_body":"response",
                      "wire_http1_trailers":True, "request_headers":{"TE":"trailers"},
                      "trailers":["x-inherited"],"expected_trailers":{"x-inherited":["global"]}})
    if trailer:
        invalid = {"name":"reject-invalid-field", "routes":[route("bad", policy={field:[{"name":"X-Invalid","value_expression":"$undefined"}]})],
                   "reference":start + f"location /bad {{ {directive} X-Invalid $undefined; }} }}",
                   "error":{"nginx":"unknown", "cauce":"undefined expression variable"}}
    else:
        invalid = {"name":"reject-invalid-field", "routes":[route("bad", policy={field:[{"name":"X-Invalid","value_expression":"$undefined"}]})],
                   "reference":start + f"location /bad {{ {directive} X-Invalid $undefined; }} }}",
                   "error":{"nginx":"unknown", "cauce":"undefined expression variable"}}
    return reference, cases, [invalid]


for _kind in ("expires", "header", "trailer"):
    PROOF_FIXTURES["http-response-" + _kind] = partial(response_fields, kind=_kind)
    MODULES["ngx_http_response_" + _kind] = PROOF_FIXTURES["http-response-" + _kind]


def header_interaction(config, port, _resources, _folder):
    config["routes"] = [gif_route("combined", "/combined", http_policy={
        "expires": "epoch",
        "response_add": [{"name":"X-Derived","value_expression":"$status"}],
        "response_trailers": [{"name":"X-Final","value_expression":"$uri"}],
    })]
    next_config = {**config, "routes": [gif_route("combined", "/combined", http_policy={"expires":"max"})]}
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test; location = /combined {{"
    old = start + "expires epoch; add_header X-Derived $status; add_trailer X-Final $uri; empty_gif; } }"
    new = start + "expires max; empty_gif; } }"
    def visit(name, max_age, *, after=False):
        return {"name":name,"target":"/combined","status":200,"expected_body_base64":GIF_BODY,
                "after_reload":after,"headers":["cache-control","x-derived"],
                "expected_headers":{"cache-control":[max_age],"x-derived":[] if after else ["200"]},
                "wire_http1_trailers":True,"request_headers":{"TE":"trailers"},
                "trailers":["x-final"],"expected_trailers":{"x-final":[] if after else ["/combined"]}}
    return old, [visit("combined-fields-before-reload","no-cache"),
                 visit("replace-composed-policy","max-age=315360000",after=True)], [], (new,next_config)


PROOF_FIXTURES["module-header-fields"] = header_interaction
MODULES["ngx_http_header_fields_combined"] = header_interaction


def substitution(config, port, resources, _folder):
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    modified = "Wed, 01 Nov 2023 09:00:00 GMT"

    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_GET(self):
            self.send_response_only(200)
            self.send_header("Content-Type", "text/plain" if self.path in ("/plain", "/types") else "text/html")
            self.send_header("Last-Modified", modified)
            self.send_header("ETag", '"origin"')
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"red TO", b"K", b"en ToKen blue TOKEN ", b"TOK"):
                self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                self.wfile.flush()
                time.sleep(.006)
            self.wfile.write(b"0\r\n\r\n")

    origin = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    resources.callback(origin.shutdown)
    address = f"127.0.0.1:{origin.server_port}"
    config["upstreams"] = [{"id":"origin","address":address,"host":"origin.test",
                            "isolation":"substitution","connections":2,"idle_connections":0,
                            "failure_backoff_ms":100}]
    config["http_policy"] = {"substitution":{"rules":[{"match":"token","replace":"replacement"}]}}
    def route(name, policy=None):
        row = {"id":name,"host":"compat.test","path_prefix":"/"+name,"upstreams":["origin"]}
        if policy:
            row["http_policy"] = {"substitution":policy}
        return row
    config["routes"] = [
        route("once"),route("repeat", {"once":False}),route("preserve",{"last_modified":True}),
        route("plain"),route("types",{"types":["text/plain"]}),
        route("dynamic",{"rules":[{"match":"ToKeN","replace":"$uri"},{"match":"blue","replace":"green"}]}),
    ]
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test; proxy_buffering off;"
    locations = "".join(f"location = /{name} {{ {options} proxy_pass http://{address}; }}"
                        for name, options in (
                            ("once", ""),("repeat","sub_filter_once off;"),("preserve","sub_filter_last_modified on;"),
                            ("plain", ""),("types","sub_filter_types text/plain;"),
                            ("dynamic","sub_filter ToKeN $uri; sub_filter blue green;"),
                        ))
    reference = "sub_filter token replacement; " + start + locations + "}"
    once = "red replacement ToKen blue TOKEN TOK"
    cases = []
    for name, target, body, held in (
        ("default-once","once",once,False),
        ("repeat-case-fold","repeat","red replacement replacement blue replacement TOK",False),
        ("preserve-weak-validator","preserve",once,True),
        ("default-media-gate","plain","red TOKen ToKen blue TOKEN TOK",True),
        ("explicit-media-type","types",once,False),
        ("dynamic-and-multiple","dynamic","red /dynamic ToKen green TOKEN TOK",False),
    ):
        etag = ['"origin"'] if target == "plain" else ['W/"origin"']
        cases.append({"name":name,"target":"/"+target,"status":200,"expected_body":body,
                      "headers":["etag","last-modified"],"expected_headers":{
                          "etag":etag if held else [],"last-modified":[modified] if held else []}})
    rejection = {"name":"reject-empty-pattern","routes":[route("bad",{"rules":[{"match":"","replace":"x"}]})],
                 "reference":start + ' location /bad { sub_filter "" x; } }',
                 "error":{"nginx":"empty search pattern","cauce":"invalid substitution match length"}}
    return reference, cases, [rejection]


PROOF_FIXTURES["http-streaming-substitution"] = substitution
MODULES["ngx_http_streaming_substitution"] = substitution


def substitution_interaction(config, port, _resources, _folder):
    def candidate(once):
        return gif_route("assembled", "/assembled", content={"type":"direct","status":200,
            "body":"TOKEN and token","content_type":"text/html"}, http_policy={
            "response_add":[{"name":"X-Body-Policy","value_expression":"$uri"}],
            "substitution":{"rules":[{"match":"token","replace":"$uri"}],"once":once},
        })
    config["routes"] = [candidate(True)]
    template = f"server {{ listen 127.0.0.1:{port}; server_name compat.test;"
    location = "location = /assembled { default_type text/html; add_header X-Body-Policy $uri; sub_filter token $uri; "
    def reference(mode):
        return template + location + f'sub_filter_once {mode}; return 200 "TOKEN and token"; }} }}'
    def visit(name, output, after=False):
        return {"name":name,"target":"/assembled","status":200,"expected_body":output,"after_reload":after,
                "headers":["x-body-policy","content-length"],"expected_headers":{"x-body-policy":["/assembled"],
                "content-length":[]}}
    return reference("on"), [
        visit("compiled-filter-and-header", "/assembled and token"),
        visit("repeat-policy-after-reload", "/assembled and /assembled", True),
    ], [], (reference("off"), {**config,"routes":[candidate(False)]})


PROOF_FIXTURES["module-streaming-substitution"] = substitution_interaction
MODULES["ngx_http_sub_filter_combined"] = substitution_interaction


def ssi(config, port, resources, _folder):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import time

    text = b'left <!--# set var="greeting" value="& hello" --><!--# echo var="greeting" --><!--# include virtual="/fragment" --> right'
    invalid = b'left <!--# unknown param="bad" --> right'
    modified = "Wed, 01 Nov 2023 09:00:00 GMT"

    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_GET(self):
            body = invalid if self.path in ("/bad", "/silent") else text
            if self.path == "/value-limit":
                body = b'left <!--# set var="v" value="much too long" --> right'
            self.send_response_only(200)
            self.send_header("Content-Type", "text/plain" if self.path in ("/plain", "/types") else "text/html")
            self.send_header("Last-Modified", modified)
            self.send_header("ETag", '"ssi-original"')
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(0, len(body), 7):
                part = body[i:i+7]
                self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                self.wfile.flush()
                time.sleep(.003)
            self.wfile.write(b"0\r\n\r\n")

    origin = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    resources.callback(origin.shutdown)
    address = f"127.0.0.1:{origin.server_port}"
    config["upstreams"] = [{"id":"origin","address":address,"host":"origin.test","isolation":"ssi",
                            "connections":2,"idle_connections":0,"failure_backoff_ms":100}]
    config["http_policy"] = {"ssi":{"enabled":True,"virtual_includes":["/fragment"]}}
    def route(name, settings=None):
        result = {"id":name,"host":"compat.test","path_prefix":"/"+name,"upstreams":["origin"]}
        if settings:
            result["http_policy"] = {"ssi":settings}
        return result
    config["routes"] = [
        route("page"), route("bad"), route("silent",{"silent_errors":True}),
        route("off",{"enabled":False}),route("preserve",{"last_modified":True}),
        route("plain"),route("types",{"types":["text/plain"]}),
        route("value-limit",{"value_length":8}),
        gif_route("fragment","/fragment",internal=True,content={"type":"direct","status":200,"body":"piece"}),
    ]
    start = f"server {{ listen 127.0.0.1:{port}; server_name compat.test; proxy_buffering off;"
    ref = "ssi on; " + start + """
        location = /fragment { internal; return 200 piece; }
    """ + "".join(f"location = /{path} {{ {settings} proxy_pass http://{address}; }}" for path, settings in (
        ("page",""),("bad",""),("silent","ssi_silent_errors on;"),("off","ssi off;"),
        ("preserve","ssi_last_modified on;"),("plain",""),("types","ssi_types text/plain;"),
        ("value-limit","ssi_value_length 8;"),
    )) + "}"
    expected = "left &amp; hellopiece right"
    return ref, [
        {"name":"split-commands-and-virtual","target":"/page","status":200,"expected_body":expected},
        {"name":"default-error","target":"/bad","status":200,"expected_body":"left [an error occurred while processing the directive] right"},
        {"name":"silence-error","target":"/silent","status":200,"expected_body":"left  right"},
        {"name":"explicit-disable","target":"/off","status":200,"expected_body":text.decode()},
        {"name":"default-type-selection","target":"/plain","status":200,"expected_body":text.decode()},
        {"name":"explicit-type-selection","target":"/types","status":200,"expected_body":expected},
        {"name":"retain-weak-validator","target":"/preserve","status":200,"expected_body":expected,
         "headers":["etag","last-modified"],"expected_headers":{"etag":['W/"ssi-original"'],"last-modified":[modified]}},
        {"name":"private-fragment","target":"/fragment","status":404,"compare_body":False},
        {"name":"bounded-value","target":"/value-limit","status":200,
         "expected_body":"left [an error occurred while processing the directive] right"},
    ], [{"name":"invalid-ssi-flag","routes":[route("bad",{"enabled":"later"})],
         "reference":start + "location /bad { ssi later; } }",
         "error":{"nginx":"invalid value","cauce":"invalid YAML"}}]


PROOF_FIXTURES["http-bounded-ssi"] = ssi
MODULES["ngx_http_bounded_ssi"] = ssi


def authorization_interaction(config, port, _resources, _folder):
    settings = {"authentication":{"request":{"target":"/check","set_expression":{"auth_result":"child:$status"}}},
                "response_add":[{"name":"X-Result","value_expression":"$auth_result"}]}
    def routes(code):
        return [
            gif_route("protected", "/protected", http_policy=settings),
            gif_route("check", "/check", internal=True, content={"type":"direct","status":code,"body":""}),
        ]
    def reference(code):
        return f"""server {{
            listen 127.0.0.1:{port};
            server_name compat.test;
            location = /protected {{
                auth_request /check; auth_request_set $auth_result "child:$status";
                add_header X-Result $auth_result; empty_gif;
            }}
            location = /check {{ internal; return {code}; }}
        }}"""
    config["routes"] = routes(204)
    return reference(204), [
        {"name":"child-result-before-reload","target":"/protected","status":200,
         "request_headers":{"X-Result":"untrusted"}, "headers":["x-result"],
         "expected_headers":{"x-result":["child:204"]},"expected_body_base64":GIF_BODY},
        {"name":"child-stays-private","target":"/check","status":404,"compare_body":False},
        {"name":"deny-after-reload","target":"/protected","status":403,"after_reload":True,"compare_body":False,
         "headers":["x-result"],"expected_headers":{"x-result":[]}},
    ], [], (reference(403),{**config,"routes":routes(403)})


PROOF_FIXTURES["module-authorization"] = authorization_interaction
MODULES["ngx_http_authorization_combined"] = authorization_interaction

from upstream_visibility import fixture as upstream_visibility_fixture
for _secured_adapter in ("proxy", "uwsgi", "grpc"):
    MODULES[f"ngx_http_{_secured_adapter}_upstream_visibility_tls"] = partial(
        upstream_visibility_fixture, _secured_adapter, tls=True)

for _protocol in ("proxy", "grpc", "fastcgi", "uwsgi", "scgi"):
    _fixture = partial(upstream_visibility_fixture, _protocol)
    PROOF_FIXTURES[f"http-{_protocol}-response-visibility"] = _fixture
    MODULES[f"ngx_http_{_protocol}_response_visibility"] = _fixture

from cache_revalidation import fixture as cache_revalidation_fixture
MODULES["ngx_http_proxy_cache_revalidation_stock_difference"] = partial(cache_revalidation_fixture, "proxy", stock=True)
from memcached import fixture as memcached_fixture

MEMCACHED_REGISTRATIONS = (
    "pass", "bind", "buffer_size", "connect_timeout", "gzip_flag",
    "next_upstream", "next_upstream_timeout", "next_upstream_tries",
    "read_timeout", "send_timeout", "socket_keepalive",
)
PROOF_FIXTURES["module-memcached"] = memcached_fixture
MODULES["ngx_http_memcached_module"] = memcached_fixture
for directive in MEMCACHED_REGISTRATIONS:
    PROOF_FIXTURES[f"memcached-{directive}"] = partial(memcached_fixture, registration=directive)
    MODULES[f"ngx_http_memcached_module_{directive}"] = PROOF_FIXTURES[f"memcached-{directive}"]

for _protocol in ("proxy", "fastcgi", "uwsgi", "scgi"):
    _fixture = partial(cache_revalidation_fixture, _protocol)
    PROOF_FIXTURES[f"http-{_protocol}-cache-revalidation"] = _fixture
    MODULES[f"ngx_http_{_protocol}_cache_revalidation"] = _fixture

PROOF_FIXTURES["stream-return-tcp"] = stream_return_registration
PROOF_FIXTURES["stream-return-access-realip"] = stream_return_interaction
MODULES["ngx_stream_return_module"] = stream_return_registration
PROOF_FIXTURES["stream-access-allow-tcp"] = stream_allow
PROOF_FIXTURES["stream-access-deny-tcp"] = stream_deny
MODULES["ngx_stream_access_module"] = stream_return_interaction
MODULES["ngx_stream_udp_echo_diagnostic"] = stream_udp_echo
MODULES["ngx_stream_access_udp_diagnostic"] = stream_udp_access
MODULES["ngx_stream_udp_multiple_responses_diagnostic"] = stream_udp_multiple_responses
MODULES["ngx_stream_ssl_alpn_diagnostic"] = stream_tls_alpn
MODULES["ngx_stream_ssl_alpn_boundaries_diagnostic"] = stream_tls_alpn_boundaries
MODULES["ngx_stream_ssl_alpn_inheritance_diagnostic"] = stream_tls_alpn_inheritance
MODULES["ngx_mail_smtp_starttls_diagnostic"] = mail_smtp_starttls
MODULES["ngx_mail_smtp_starttls_wrong_name_diagnostic"] = smtp_wrong_name
MODULES["ngx_mail_smtp_implicit_diagnostic"] = mail_smtp_implicit


def approval_oracle(resources, decide):
    class Approval(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response_only(decide(self.headers))
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_):
            pass

    return start_authorization_backend(resources, Approval)


def start_authorization_backend(resources, handler):
    backend = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler))
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    resources.callback(backend.shutdown)
    return f"127.0.0.1:{backend.server_port}"


def parent_satisfy_all(config, port, resources, _folder):
    address = approval_oracle(
        resources, lambda headers: 204 if headers.get("X-Fixture-Approval") == "approved" else 403
    )
    config["upstreams"] = [{"id": "approval", "address": address, "host": "fixture.test",
                            "isolation": "fixture", "connections": 4, "idle_connections": 0,
                            "failure_backoff_ms": 100}]
    config["routes"] = [
        {"id": "parent", "host": "compat.test", "path_prefix": "/parent/",
         "content": {"type": "direct", "status": 404, "body": ""},
         "http_policy": {"authentication": {"satisfy": "all",
             "request": {"target": "/approval", "forward_headers": ["X-Fixture-Approval"]}}}},
        gif_route("child", "/parent/child", parent="parent", http_policy={
            "access": {"rules": [{"action": "allow", "network": "127.0.0.1"},
                                 {"action": "deny", "network": "all"}]}}),
        {"id": "approval", "host": "compat.test", "path_prefix": "/approval",
         "path_match": "exact", "internal": True, "upstreams": ["approval"]},
    ]
    reference = f"""server {{ listen 127.0.0.1:{port}; server_name compat.test;
      location /parent/ {{
        satisfy all;
        auth_request /approval;
        location = /parent/child {{ allow 127.0.0.1; deny all; empty_gif; }}
      }}
      location = /approval {{
        internal;
        proxy_pass http://{address};
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Fixture-Approval $http_x_fixture_approval;
      }}
    }}"""
    return reference, [
        {"name": "child-local-access-and-inherited-approval", "target": "/parent/child",
         "request_headers": {"X-Fixture-Approval": "approved"}, "status": 200,
         "expected_body_base64": GIF_BODY},
        {"name": "child-local-access-without-inherited-approval", "target": "/parent/child",
         "status": 403, "compare_body": False},
    ], []


MODULES["http-parent-satisfy-diagnostic"] = parent_satisfy_all


def child_authorization_override(config, port, resources, _folder):
    calls = []
    lock = threading.Lock()

    def oracle(name, approved_cases):
        def decide(headers):
            engine = headers.get("Host")
            case = headers.get("X-Fixture-Case")
            status = 204 if case in approved_cases else 403
            with lock:
                calls.append((engine, case, name, status))
            return status

        return approval_oracle(resources, decide)

    def policy(name):
        return {"authentication": {"request": {
            "target": f"/auth-{name}", "forward_headers": ["X-Fixture-Case"],
        }}}

    addresses = {
        "parent": oracle("parent", {"parent-control", "child-denied"}),
        "child": oracle("child", {"child-allowed"}),
    }
    config["upstreams"] = [
        {"id": name, "address": address, "host": "cauce.fixture", "isolation": "fixture",
         "connections": 4, "idle_connections": 0, "failure_backoff_ms": 100}
        for name, address in addresses.items()
    ]
    config["routes"] = [
        gif_route("parent", "/parent/", path_match="prefix", http_policy=policy("parent")),
        gif_route("child", "/parent/child", parent="parent", http_policy=policy("child")),
        *({"id": f"auth-{name}", "host": "compat.test", "path_prefix": f"/auth-{name}",
           "path_match": "exact", "internal": True, "upstreams": [name]} for name in addresses),
    ]
    reference = f"""server {{ listen 127.0.0.1:{port}; server_name compat.test;
      location /parent/ {{
        auth_request /auth-parent;
        empty_gif;
        location = /parent/child {{ auth_request /auth-child; empty_gif; }}
      }}
    """
    for name, address in addresses.items():
        reference += f"""location = /auth-{name} {{
          internal;
          proxy_pass http://{address};
          proxy_pass_request_body off;
          proxy_set_header Content-Length "";
          proxy_set_header Host nginx.fixture;
          proxy_set_header X-Fixture-Case $http_x_fixture_case;
        }}
        """
    reference += "}"
    cases = [
        {"name": case, "target": target, "status": status,
         "request_headers": {"X-Fixture-Case": case},
         **({"expected_body_base64": GIF_BODY} if status == 200 else {"compare_body": False})}
        for case, target, status in (
            ("parent-control", "/parent/", 200),
            ("child-allowed", "/parent/child", 200),
            ("child-denied", "/parent/child", 403),
        )
    ]

    def check_calls():
        expected = sorted(
            (engine, case, oracle_name, status)
            for engine in ("cauce.fixture", "nginx.fixture")
            for case, oracle_name, status in (
                ("parent-control", "parent", 204),
                ("child-allowed", "child", 204),
                ("child-denied", "child", 403),
            )
        )
        with lock:
            observed = sorted(calls, key=repr)
        if receipt := os.environ.get("CAUCE_TEST_AUTH_OVERRIDE_RECEIPT"):
            Path(receipt).write_text(json.dumps(observed, indent=2) + "\n")
        if observed != sorted(expected, key=repr):
            raise RuntimeError(f"unexpected authorization calls: {observed!r}")

    resources.callback(check_calls)
    return reference, cases, []


MODULES["http-child-auth-override-diagnostic"] = child_authorization_override


def child_authorization_assignment(config, port, resources, _folder):
    calls = []
    lock = threading.Lock()

    class Echo(BaseHTTPRequestHandler):
        def do_GET(self):
            marker = self.headers.get("X-Fixture-Marker", "")
            with lock:
                calls.append((self.headers.get("Host"), self.path, marker))
            body = marker.encode()
            self.send_response_only(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    auth = approval_oracle(
        resources, lambda headers: 204 if headers.get("X-Fixture-Approval") == "approved" else 403
    )
    echo = start_authorization_backend(resources, Echo)
    config["upstreams"] = [
        {"id": name, "address": address, "host": "cauce.fixture", "isolation": "fixture",
         "connections": 4, "idle_connections": 0, "failure_backoff_ms": 100}
        for name, address in (("auth", auth), ("echo", echo))
    ]

    forward = {"request_set_expression": {"X-Fixture-Marker": "$fixture_marker"}}

    def route(name, path, **settings):
        return {"id": name, "host": "compat.test", "path_prefix": path, **settings}

    def policy(level):
        return {"authentication": {"request": {
            "target": "/verify", "forward_headers": ["X-Fixture-Approval"],
            "set_expression": {"fixture_marker": f"{level}:$status"},
        }}}

    config["routes"] = [
        route("parent", "/parent/", upstreams=["echo"], headers=forward, http_policy=policy("parent")),
        route("child", "/parent/child", path_match="exact", parent="parent", upstreams=["echo"],
              headers=forward, http_policy=policy("child")),
        route("verify", "/verify", path_match="exact", internal=True, upstreams=["auth"]),
    ]
    reference = f"""server {{ listen 127.0.0.1:{port}; server_name compat.test;
      location /parent/ {{
        auth_request /verify;
        auth_request_set $fixture_marker "parent:$status";
        proxy_set_header Host nginx.fixture;
        proxy_set_header X-Fixture-Marker $fixture_marker;
        proxy_pass http://{echo};
        location = /parent/child {{
          auth_request_set $fixture_marker "child:$status";
          proxy_pass http://{echo};
        }}
      }}
      location = /verify {{
        internal;
        proxy_pass http://{auth};
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Fixture-Approval $http_x_fixture_approval;
      }}
    }}"""
    cases = [
        {"name": f"{level}-assignment", "target": target, "status": 200,
         "request_headers": {"X-Fixture-Approval": "approved"}, "expected_body": f"{level}:204"}
        for level, target in (("parent", "/parent/"), ("child", "/parent/child"))
    ]
    cases.append({"name": "child-denial-before-echo", "target": "/parent/child",
                  "status": 403, "compare_body": False})

    def check_echo():
        expected = sorted(
            (engine, target, f"{level}:204")
            for engine in ("cauce.fixture", "nginx.fixture")
            for level, target in (("parent", "/parent/"), ("child", "/parent/child"))
        )
        with lock:
            observed = sorted(calls, key=repr)
        if receipt := os.environ.get("CAUCE_TEST_AUTH_OVERRIDE_RECEIPT"):
            Path(receipt).write_text(json.dumps(observed, indent=2) + "\n")
        if observed != sorted(expected, key=repr):
            raise RuntimeError(f"unexpected echo calls: {observed!r}")

    resources.callback(check_echo)
    return reference, cases, []


MODULES["http-child-auth-assignment-diagnostic"] = child_authorization_assignment
