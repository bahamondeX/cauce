"""Observe conditional origin requests after a shared cache entry expires."""

from collections import Counter
from copy import deepcopy
import http.client
import json
import socketserver
import struct
import threading

from application.test_application import decode_params, receive, record


def cgi_request(stream, protocol):
    if protocol == "fastcgi":
        data = bytearray()
        while row := receive(stream):
            if row[0] == 4:
                data.extend(row[1])
            if row == (5, b""):
                return decode_params(data)
    elif protocol == "uwsgi":
        prefix = stream.read(4)
        if len(prefix) != 4:
            return None
        data = stream.read(struct.unpack("<BHB", prefix)[1])
        cursor = 0
        fields = {}
        while cursor < len(data):
            name_size = int.from_bytes(data[cursor:cursor + 2], "little")
            cursor += 2
            name = data[cursor:cursor + name_size].decode()
            cursor += name_size
            value_size = int.from_bytes(data[cursor:cursor + 2], "little")
            cursor += 2
            fields[name] = data[cursor:cursor + value_size].decode()
            cursor += value_size
        return fields
    else:
        size = bytearray()
        while (byte := stream.read(1)).isdigit():
            size.extend(byte)
        if byte == b":":
            fields = stream.read(int(size)).decode().split("\0")
            if stream.read(1) != b",":
                return None
            return dict(zip(fields[:-1:2], fields[1:-1:2], strict=True))
    return None


def fixture(protocol, config, port, resources, folder, *, stock=False):
    dates = {"Last-Modified": "Sun, 06 Nov 1994 08:49:37 GMT", "ETag": '"version-one"'}
    counts = Counter()
    lock = threading.Lock()

    class Origin(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(2)
            if protocol == "proxy":
                request = self.rfile.readline()
                if not request:
                    return
                target = request.split()[1].decode()
                headers = http.client.parse_headers(self.rfile)
                modified, matched = headers.get("If-Modified-Since"), headers.get("If-None-Match")
            else:
                fields = cgi_request(self.rfile, protocol)
                if fields is None:
                    return
                target = fields["REQUEST_URI"]
                modified = fields.get("HTTP_IF_MODIFIED_SINCE")
                matched = fields.get("HTTP_IF_NONE_MATCH")
            path = target.split("?", 1)[0]
            validators = {
                "/etag": {"ETag": dates["ETag"]},
                "/modified": {"Last-Modified": dates["Last-Modified"]},
                "/no-validator": {},
            }.get(path, dates)
            if validators and (modified, matched) == (validators.get("Last-Modified"), validators.get("ETag")):
                status, body = "304 Not Modified", b""
            elif modified or matched:
                status, body = "200 OK", b"unexpected validators"
            else:
                with lock:
                    counts[target] += 1
                    body = b"initial" if counts[target] <= 2 else b"replacement"
                status = "200 OK"
            line = "HTTP/1.1 " if protocol == "proxy" else "Status: "
            output = f"{line}{status}\r\n"
            if protocol == "proxy":
                output += "Connection: close\r\n"
            output += "Cache-Control: public, max-age=2\r\nX-Origin-Secret: hidden\r\n"
            output += "".join(f"{key}: {value}\r\n" for key, value in validators.items())
            output += "X-Renewal-Metadata: " + ("new" if status.startswith("304") else "old") + "\r\n"
            if status == "200 OK":
                output += f"Content-Length: {len(body)}\r\n"
            wire = (output + "\r\n").encode() + body
            if protocol == "fastcgi":
                wire = record(6, wire) + record(6) + record(3, bytes(8))
            self.wfile.write(wire)

    server = resources.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    resources.callback(server.shutdown)
    address = f"127.0.0.1:{server.server_address[1]}"
    host = "compat.test"
    config["upstreams"] = [{
        "id": "origin", "address": address, "host": "origin.test",
        "protocol": "http1" if protocol == "proxy" else protocol, "isolation": "cache-revalidation",
        "connections": 4, "idle_connections": 0, "failure_backoff_ms": 100,
    }]
    config["http_policy"] = {"upstream": {"cache_revalidate": True},
                             "upstream_response_headers": {"hide": ["X-Origin-Secret"]}}

    def route(name, policy=None, server_name=host, **fields):
        route = {"id": name, "host": server_name, "path_prefix": f"/{name}", "path_match": "exact",
                 "upstreams": ["origin"], "cache": {"ttl": "2s"}}
        route.update(fields)
        if protocol != "proxy":
            route["application"] = ({"document_root": "/fixture", "script": "index.php",
                                     "script_name": "/index.php"} if protocol == "fastcgi" else {})
        if policy is not None:
            route["http_policy"] = {"upstream": {"cache_revalidate": policy}}
        return route

    config["server_policies"] = {"server-off.test": {"upstream": {"cache_revalidate": False}}}
    config["routes"] = [
        route("enabled"), route("disabled", False), route("etag"), route("modified"),
        route("no-validator"), route("flip"),
        route("server-disabled", server_name="server-off.test", path_match="prefix"),
        route("server-disabled/override", True, "server-off.test", id="server-override", parent="server-disabled"),
    ]
    cache_root = json.dumps(str(folder / "reference-cache"))
    cache = f"{protocol}_cache"
    directive = f"{cache}_revalidate"
    server = f"server {{ listen 127.0.0.1:{port}; server_name {host};"
    scheme = "http://" if protocol == "proxy" else ""
    request_uri = "" if protocol == "proxy" else f"{protocol}_param REQUEST_URI $request_uri;"
    handler = f"{protocol}_pass {scheme}{address}; {request_uri}"
    reference = f"""{cache}_path {cache_root} keys_zone=fixture:1m;
      {directive} on;
      {protocol}_hide_header X-Origin-Secret;
      {server}
        {cache} fixture;
        {cache}_key $request_uri;
        location = /enabled {{ {handler} }}
        location = /disabled {{ {handler} {directive} off; }}
        location = /etag {{ {handler} }}
        location = /modified {{ {handler} }}
        location = /no-validator {{ {handler} }}
        location = /flip {{ {handler} }}
      }}
      server {{ listen 127.0.0.1:{port}; server_name server-off.test;
        {cache} fixture;
        {cache}_key $request_uri;
        {directive} off;
        location /server-disabled {{
            {handler}
            location = /server-disabled/override {{ {handler} {directive} on; }}
        }}
      }}
    """
    def case(name, mode, body, **options):
        return {"name": name, "target": f"/{mode}", "status": 200, "expected_body": body,
                "headers": ["x-origin-secret"], "expected_headers": {"x-origin-secret": []}, **options}

    cases = [
        case("fill-enabled", "enabled", "initial"),
        case("fill-disabled", "disabled", "initial"),
        case("fresh-hit-enabled", "enabled", "initial"),
        case("fresh-hit-disabled", "disabled", "initial"),
        case("fill-etag", "etag", "initial"),
        case("fill-modified", "modified", "initial"),
        case("fill-without-validators", "no-validator", "initial"),
        case("fill-server-off", "server-disabled", "initial", host="server-off.test"),
        case("fill-location-override", "server-disabled/override", "initial", host="server-off.test"),
        case("fill-before-reload", "flip?prior", "initial"),
        case("stale-revalidate-with-both-validators", "enabled", "initial", delay_before_ms=3200),
        case("stale-replace-without-validators", "disabled", "replacement"),
        case("etag-only-renewal", "etag", "initial"),
        case("last-modified-only-renewal", "modified", "initial"),
        case("no-validators-replaces", "no-validator", "replacement"),
        case("server-off-replaces", "server-disabled", "replacement", host="server-off.test"),
        case("nested-location-restores-renewal", "server-disabled/override", "initial", host="server-off.test"),
        case("hit-after-renewal", "enabled", "initial"),
        case("hit-after-replacement", "disabled", "replacement"),
        case("fill-after-reload", "flip?next", "initial", after_reload=True),
        case("reload-switches-off", "flip?next", "replacement", after_reload=True, delay_before_ms=3200),
    ]
    if stock:
        config["http_policy"].pop("upstream")
        return reference.replace(f"{directive} on;", "", 1), [
            case("stock-fill", "etag", "initial"),
            case("stock-expiry", "etag", "replacement", delay_before_ms=3200),
        ], []
    updated = deepcopy(config)
    next(route for route in updated["routes"] if route["id"] == "flip")["http_policy"] = {
        "upstream": {"cache_revalidate": False},
    }
    return reference, cases, [
        {"name": "reject-revalidate-flag", "routes": [route("bad", "other")],
         "reference": server + f" location /bad {{ {handler} {directive} other; }} }}",
         "error": {"nginx": 'invalid value', "cauce": "invalid YAML"}},
        {"name": "reject-duplicate-revalidate-flag", "routes": [route("bad", True)],
         "duplicate_cauce": "http_policy",
         "reference": server + f" location /bad {{ {handler} {directive} on; {directive} off; }} }}",
         "error": {"nginx": "is duplicate", "cauce": "invalid YAML"}},
    ], (reference.replace(f"location = /flip {{ {handler} }}",
                         f"location = /flip {{ {handler} {directive} off; }}"), updated)
