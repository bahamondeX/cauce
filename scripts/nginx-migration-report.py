#!/usr/bin/env python3
"""Audit an NGINX config offline and preview bounded HTTP, Stream and SMTP subsets."""

import argparse
from dataclasses import dataclass, field
import glob
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 1_048_576
MAX_INCLUDE_FILES = 128
MAX_INCLUDE_DEPTH = 16
VARIABLE = re.compile(r"(?<!\\)\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*|[0-9]+))")
TOKEN = re.compile(
    r"""(?P<space>\s+|\#[^\n]*)|(?P<quoted>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""
    r"""|(?P<punct>[{};])|(?P<word>(?:\\.|\$\{[A-Za-z0-9_]+\}|[^\s{};\#'"\\])+)""",
    re.S,
)
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9-]*\Z")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
STRUCTURE = {("http",), ("events",), ("http", "server"), ("stream",), ("stream", "server"), ("mail",), ("mail", "server")}
VALUE_BLOCKS = {"charset_map", "geo", "map", "split_clients", "types"}
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]{1,64}\Z")
RESERVED_HEADERS = {
    "host", "connection", "keep-alive", "proxy-connection", "transfer-encoding",
    "content-length", "content-type", "content-encoding", "trailer", "te", "upgrade",
    "proxy-authenticate", "proxy-authorization", "forwarded", "x-real-ip", "x-request-id",
    "traceparent", "tracestate", "baggage",
}


@dataclass
class Directive:
    name: str
    line: int
    args: list[str]
    children: list["Directive"] | None = field(default=None)
    source: str | None = None


def parse(text, source=None):
    root = []
    blocks = [root]
    args = []
    line = start = 1
    offset = 0
    while offset < len(text):
        token = TOKEN.match(text, offset)
        if token is None:
            raise ValueError(f"cannot tokenize configuration at line {line}")
        kind = token.lastgroup
        value = token.group()
        token_line = line
        line += value.count("\n")
        offset = token.end()
        if kind == "space":
            continue
        if kind != "punct":
            if not args:
                start = token_line
            args.append(value[1:-1] if kind == "quoted" else value)
            continue
        if value == "}":
            if len(blocks) == 1 or args:
                raise ValueError(f"unexpected closing brace at line {token_line}")
            blocks.pop()
            continue
        if not args:
            raise ValueError(f"expected a directive at line {token_line}")
        children = [] if value == "{" else None
        blocks[-1].append(Directive(args[0], start, args[1:], children, source))
        if children is not None:
            if len(blocks) >= 64:
                raise ValueError(f"nesting exceeds limit at line {token_line}")
            blocks.append(children)
        args = []
    if args or len(blocks) != 1:
        raise ValueError(f"incomplete directive or block at line {line}")
    return root


def expanded_config(path, include_root):
    root = include_root.resolve(strict=True) if include_root else None
    if root and not root.is_dir():
        raise ValueError("include root must be a directory")
    total_bytes = 0
    files = []
    includes = []
    active = set()

    def read(file):
        nonlocal total_bytes
        if file in active:
            raise ValueError("include cycle")
        if len(active) >= MAX_INCLUDE_DEPTH or len(files) >= MAX_INCLUDE_FILES:
            raise ValueError("configuration include depth or file budget exceeded")
        location = str(file.relative_to(root)) if root and file.is_relative_to(root) else file.name
        fd = os.open(file, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("configuration input must be a regular file")
            data = stream.read(MAX_BYTES - total_bytes + 1)
        total_bytes += len(data)
        if total_bytes > MAX_BYTES:
            raise ValueError("configuration exceeds 1 MiB")
        files.append(location)
        active.add(file)
        try:
            items = parse(data.decode("utf-8"), source=location)
            return expand(items) if root else items
        except ValueError as error:
            raise ValueError(f"{location}: {error}") from None
        finally:
            active.remove(file)

    def expand(nodes):
        result = []
        for node in nodes:
            if node.name != "include":
                if node.children is not None:
                    node.children = expand(node.children)
                result.append(node)
                continue
            if len(node.args) != 1 or node.children is not None:
                raise ValueError(f"invalid include at line {node.line}")
            value = node.args[0]
            if "$" in value or "\\" in value or "**" in value or any(part == ".." for part in Path(value).parts):
                raise ValueError(f"unsupported include pattern at line {node.line}")
            pattern = Path(value)
            if pattern.is_absolute():
                if not pattern.is_relative_to(root):
                    raise ValueError(f"include outside root at line {node.line}")
            else:
                pattern = root / pattern
            matches = list(itertools.islice(glob.iglob(str(pattern)), MAX_INCLUDE_FILES + 1))
            if not matches and not glob.has_magic(value):
                raise ValueError(f"include file missing at line {node.line}")
            if len(matches) + len(files) > MAX_INCLUDE_FILES:
                raise ValueError("configuration include file budget exceeded")
            targets = []
            for entry in sorted(matches):
                included = Path(entry).resolve(strict=True)
                if not included.is_relative_to(root):
                    raise ValueError(f"include outside root at line {node.line}")
                targets.append(str(included.relative_to(root)))
                result.extend(read(included))
            includes.append({"source": node.source, "line": node.line, "files": targets})
        return result

    items = read(path.resolve(strict=True))
    return items, files, includes


def variable_uses(nodes):
    for node in nodes:
        names = sorted({match[1] or match[2] for value in node.args for match in VARIABLE.finditer(value)})
        if names:
            yield {"source": node.source, "line": node.line, "variables": names,
                   "status": "manual_review"}
        yield from variable_uses(node.children or [])


def inventory(matrix):
    by_name = {}
    collections = [matrix["modules"]]
    collections.extend(add_on["modules"] for add_on in matrix.get("add_ons", {}).values())
    for modules in collections:
        for module, record in modules.items():
            for definition in record["definitions"]:
                for directive in definition["directives"]:
                    by_name.setdefault(directive["name"], {})[module] = directive
    return by_name


def audit(directives, registry, prefix=()):
    for node in directives:
        # nginx's types and geo blocks contain value rows. Keep arbitrary data and
        # directive arguments out of the diagnostics.
        is_value = VALUE_BLOCKS.intersection(prefix) or not IDENTIFIER.fullmatch(node.name)
        name = "<value>" if is_value else node.name
        path = (*prefix, name)
        options = registry.get(name, {})
        variants = [
            {"module": module, "status": row.get("status", "unsupported"),
             **({"notes": row["notes"]} if "notes" in row else {})}
            for module, row in sorted(options.items())
            if "within" not in row or row["within"] in prefix
        ]
        status = "structure" if path in STRUCTURE else "unsupported"
        scope = next((level for level in path[:-1] if level in {"http", "stream", "mail"}), "main")
        relevant = [
            variant for variant in variants
            if variant["module"].startswith(f"ngx_{scope}_")
        ]
        if any(variant["status"] == "partial" for variant in relevant):
            status = "manual_review"
        row = {"directive": name, "source": node.source, "line": node.line, "context": list(prefix),
               "status": status, "reference_variants": variants}
        if name == "include":
            row["notes"] = "Provide --include-root to expand this include."
        yield row
        yield from audit(node.children or [], registry, path)


HTTP_PREVIEW_BLOCKERS = {
    "proxy_read_timeout": "proxy_read_timeout governs upstream headers and reads; Cauce requires an independent absolute response-header deadline",
    "proxy_cache_path": "NGINX disk zones and shared indexes require explicit storage and quota mapping",
    "proxy_cache": "cache activation requires review of public response admission and invalidation scope",
    "proxy_cache_key": "NGINX key expressions do not map to Cauce's normalized, route-scoped cache key",
    "proxy_cache_valid": "NGINX status-based fallback TTL does not map to Cauce's public freshness cap",
    "proxy_cache_purge": "explicit cache purging does not map to Cauce's successful-write invalidation",
    "proxy_cache_use_stale": "NGINX stale conditions require manual mapping",
    "proxy_cache_background_update": "NGINX background refresh requires manual mapping",
    "proxy_cache_bypass": "NGINX bypass expressions require manual admission mapping",
    "proxy_no_cache": "NGINX storage predicates require manual admission mapping",
}


def http_preview_blockers(audit_rows):
    return [
        {"directive": row["directive"], "source": row["source"], "line": row["line"],
         "diagnostic": HTTP_PREVIEW_BLOCKERS[row["directive"]]}
        for row in audit_rows
        if row["context"] and row["context"][0] == "http" and row["directive"] in HTTP_PREVIEW_BLOCKERS
    ]


def one_value(items, name):
    matches = [node for node in items if node.name == name]
    if len(matches) != 1 or len(matches[0].args) != 1 or matches[0].children is not None:
        raise ValueError(f"preview requires one {name} with a single argument")
    return matches[0].args[0]


def ipv4_socket(value):
    host, separator, port = value.partition(":")
    if not separator or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("preview requires explicit IPv4:port addresses")
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError:
        raise ValueError("preview requires explicit IPv4:port addresses") from None
    return f"{address}:{int(port)}"


def server_names(items):
    directives = [node for node in items if node.name == "server_name"]
    if len(directives) != 1 or not directives[0].args or directives[0].children is not None:
        raise ValueError("preview requires one server_name directive with explicit DNS names")
    names = []
    for value in directives[0].args:
        name = value.lower()
        domain = name[2:] if name.startswith("*.") else name.removesuffix(".*")
        if not value.isascii() or len(domain) > 253 or not all(
            DNS_LABEL.fullmatch(label) for label in domain.split(".")
        ):
            raise ValueError("preview supports DNS names and complete leading or trailing wildcard labels")
        if name not in names:
            names.append(name)
    return names


def header_preview(nodes):
    policy = {}
    seen = {"request": set(), "response": set()}
    for node in nodes:
        if node.name == "proxy_pass":
            continue
        if (node.children is not None or
                (node.name, len(node.args)) not in {("proxy_set_header", 2), ("proxy_hide_header", 1)}):
            raise ValueError("preview supports proxy_pass and literal proxy header policies only")
        direction = "request" if node.name == "proxy_set_header" else "response"
        name = node.args[0].lower()
        if (not HEADER_NAME.fullmatch(name) or name in RESERVED_HEADERS
                or name.startswith(("x-forwarded-", "grpc-", "sec-websocket-"))
                or name in seen[direction] or len(seen[direction]) == 16):
            raise ValueError("preview header name is invalid, protected, duplicate, or over budget")
        seen[direction].add(name)
        value = node.args[1] if direction == "request" else ""
        if any(not 32 <= ord(byte) <= 126 or byte in "$\\" for byte in value):
            raise ValueError("preview requires unescaped static proxy header values")
        edits = policy.setdefault(direction, {})
        if value:
            edits.setdefault("set", {})[name] = value
        else:
            edits.setdefault("remove", []).append(name)
    if sum(len(key) + len(value) + 4 for key, value in
           policy.get("request", {}).get("set", {}).items()) > 4096:
        raise ValueError("preview request header values exceed 4 KiB")
    return policy


def real_ip_preview(items):
    names = {"set_real_ip_from", "real_ip_header", "real_ip_recursive"}
    declarations = [item for item in items if item.name in names]
    if not declarations:
        return None
    trusted = []
    for item in declarations:
        if item.children is not None or len(item.args) != 1:
            raise ValueError("preview requires literal real-IP settings")
        if item.name == "set_real_ip_from":
            try:
                network = str(ipaddress.ip_network(item.args[0], strict=False))
            except ValueError:
                raise ValueError("preview requires literal trusted IPv4 or IPv6 addresses") from None
            if network not in trusted:
                trusted.append(network)
    if not 1 <= len(trusted) <= 256:
        raise ValueError("preview requires 1 to 256 trusted networks")
    headers = [item.args[0].lower() for item in declarations if item.name == "real_ip_header"]
    recursive = [item.args[0] for item in declarations if item.name == "real_ip_recursive"]
    if len(headers) > 1 or (headers and headers[0] not in {"x-forwarded-for", "x-real-ip"}):
        raise ValueError("preview requires X-Forwarded-For or X-Real-IP")
    if len(recursive) > 1 or (recursive and recursive[0] not in {"on", "off"}):
        raise ValueError("preview requires real_ip_recursive on or off")
    return {"trusted_proxies":trusted, "header":headers[0].replace("-", "_") if headers else "x_real_ip",
            "recursive": recursive == ["on"], "forwarding":"replace"}


def empty_gif_preview(nodes):
    if not any(node.name == "empty_gif" for node in nodes):
        return None
    flag = [node for node in nodes if node.name == "empty_gif"]
    if len(flag) != 1 or flag[0].args or flag[0].children is not None:
        raise ValueError("empty_gif preview requires one bare location directive")
    extra = [node for node in nodes if node.name != "empty_gif"]
    settings = {"type": "empty_gif"}
    if extra:
        mode = one_value(extra, "if_modified_since")
        if len(extra) != 1 or mode not in {"off", "before", "exact"}:
            raise ValueError("empty_gif preview supports only if_modified_since off, before or exact")
        settings["if_modified_since"] = mode
    return settings


def direct_preview(nodes):
    if len(nodes) != 1 or nodes[0].name != "return":
        return None
    node = nodes[0]
    if (node.children is not None or len(node.args) != 2 or node.args[0] != "200"
            or not re.fullmatch(r"[ -~]{0,4096}", node.args[1])):
        return None
    body = node.args[1]
    content = {"type": "direct", "status": 200, "content_type": "text/plain"}
    if "$" not in body:
        return {**content, "body": body}
    cursor, operations = 0, 0
    for variable in re.finditer(r"\$([A-Za-z0-9_]+)", body):
        literal = body[cursor:variable.start()]
        if "$" in literal or variable[1] not in {"uri", "request_method", "args", "scheme"}:
            raise ValueError("return body preview requires supported bare request variables")
        operations += 1 + bool(literal)
        cursor = variable.end()
    remainder = body[cursor:]
    if "$" in remainder or operations + bool(remainder) > 64:
        raise ValueError("return body preview has unsupported syntax or exceeds the expression budget")
    return {**content, "body_expression": body}


DIRECTORY_PREVIEW = {
    "random_index": None,
    "autoindex": "enabled",
    "autoindex_exact_size": "exact_size",
    "autoindex_format": "format",
    "autoindex_localtime": "localtime",
}


def directory_preview(nodes):
    policy = {}
    autoindex = {}
    for name, field in DIRECTORY_PREVIEW.items():
        if not any(node.name == name for node in nodes):
            continue
        value = one_value(nodes, name)
        choices = {"html", "xml", "json", "jsonp"} if field == "format" else {"on", "off"}
        if value not in choices:
            raise ValueError(f"unsupported {name} option")
        if name == "random_index":
            policy[name] = value == "on"
        else:
            autoindex[field] = value if field == "format" else value == "on"
    if autoindex:
        policy["autoindex"] = autoindex
    return policy


def static_preview(nodes, location_mode, location_path):
    fields = {node.name for node in nodes}
    base = fields.intersection({"root", "alias"})
    if not base:
        return None
    if len(base) != 1 or not fields.issubset({"root", "alias", "index", "try_files", *DIRECTORY_PREVIEW}):
        raise ValueError("static preview requires a literal root or alias and supported directory policies")
    field, = base
    path = one_value(nodes, field)
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", path) or any(part in {".", ".."} for part in path.split("/")):
        raise ValueError("static preview requires an absolute literal directory")
    if field == "alias" and (location_mode != "literal_prefix" or not location_path.endswith("/") or not path.endswith("/")):
        raise ValueError("alias preview requires a literal prefix and directory with trailing slashes")
    content = {"type": "static", field: path}
    index = [node for node in nodes if node.name == "index"]
    if index:
        if (len(index) != 1 or index[0].children is not None or not index[0].args
                or len(index[0].args) > 16
                or any(not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,254}", value) for value in index[0].args)):
            raise ValueError("static preview requires literal index filenames")
    directory_policy = directory_preview(nodes)
    if index:
        directory_policy["index"] = index[0].args
    tries = [node for node in nodes if node.name == "try_files"]
    if tries:
        if (len(tries) != 1 or tries[0].children is not None
                or tries[0].args not in (["$uri", "=404"], ["$uri/", "=404"], ["$uri", "$uri/", "=404"])):
            raise ValueError("try_files preview supports only $uri and $uri/ ending in =404")
        content["try_files"] = tries[0].args[:-1]
        if set(directory_policy) - {"index"}:
            raise ValueError("preview requires manual mapping when directory listings combine with try_files")
        if index:
            content["index"] = directory_policy.pop("index")
    return content, directory_policy


def redirect_preview(nodes):
    if len(nodes) != 1 or nodes[0].name != "return":
        return None
    node = nodes[0]
    if node.children is not None or len(node.args) != 2 or node.args[0] not in {"301", "302", "303", "307", "308"}:
        raise ValueError("preview supports only literal redirect return statements")
    target = node.args[1]
    if (not re.fullmatch(r"/[A-Za-z0-9_~./?&=-]{0,255}", target) or target.startswith("//")
            or "//" in target.split("?",1)[0]
            or any(p in {".",".."} for p in target.split("?",1)[0].split("/"))):
        raise ValueError("preview requires a static origin-relative redirect")
    return dict(kind="redirect", status=int(node.args[0]), target=target, query="replace")


TLS_PREVIEW_DIRECTIVES = {
    "ssl_certificate", "ssl_certificate_key", "ssl_protocols",
    "ssl_client_certificate", "ssl_verify_client",
}


def listen_preview(items):
    listeners = [node for node in items if node.name == "listen"]
    if len(listeners) != 1 or listeners[0].children is not None:
        raise ValueError("preview requires one explicit listener")
    if not listeners[0].args:
        raise ValueError("preview requires one explicit listener address")
    address, *flags = listeners[0].args
    if flags not in ([], ["ssl"]):
        raise ValueError("preview supports only a plain or ssl IPv4 listener")
    has_tls = any(node.name in TLS_PREVIEW_DIRECTIVES for node in items)
    if not flags:
        if has_tls:
            raise ValueError("TLS preview requires listen with the ssl flag")
        return ipv4_socket(address), None

    def absolute_file(directive):
        path = one_value(items, directive)
        if not re.fullmatch(r"/[A-Za-z0-9_./-]+", path):
            raise ValueError(f"preview requires an absolute literal {directive} file path")
        return path

    tls = {
        "cert_file": absolute_file("ssl_certificate"),
        "key_file": absolute_file("ssl_certificate_key"),
    }
    protocols = [node for node in items if node.name == "ssl_protocols"]
    if protocols:
        versions = {"TLSv1.2": "tls1.2", "TLSv1.3": "tls1.3"}
        node = protocols[0]
        if (len(protocols) != 1 or node.children is not None or not node.args
                or len(set(node.args)) != len(node.args)
                or any(value not in versions for value in node.args)):
            raise ValueError("preview supports only TLSv1.2 and TLSv1.3 protocol policies")
        tls["versions"] = [versions[version] for version in node.args]
    verify = one_value(items, "ssl_verify_client") if any(
        node.name == "ssl_verify_client" for node in items
    ) else "off"
    if verify == "on":
        tls["client_ca_file"] = absolute_file("ssl_client_certificate")
    elif verify != "off" or any(node.name == "ssl_client_certificate" for node in items):
        raise ValueError("client authentication preview requires ssl_verify_client on and an explicit trust bundle")
    return ipv4_socket(address), tls


HTTP_UPSTREAM_PREVIEW = {
    "proxy_request_buffering": "request_buffer",
    "proxy_buffering": "response_buffer",
    "proxy_connect_timeout": "connect_ms",
    "proxy_socket_keepalive": "socket_keepalive",
}


def http_upstream_preview(nodes, limits):
    policy = {}
    for directive, field in HTTP_UPSTREAM_PREVIEW.items():
        if not any(node.name == directive for node in nodes):
            continue
        value = one_value(nodes, directive)
        if field == "connect_ms":
            amount = migration_duration(value)
            if duration_milliseconds(amount) > duration_milliseconds(limits[field]):
                raise ValueError("HTTP connect timeout exceeds the preview's process limit")
            policy[field] = amount
        elif field == "socket_keepalive":
            flag = value.lower()
            if flag not in {"on", "off"}:
                raise ValueError("proxy_socket_keepalive requires on or off")
            policy[field] = flag
        elif value == "off":
            policy[field] = {"mode": "streaming"}
        else:
            raise ValueError("buffered NGINX routes require explicit Cauce memory and disk quota selection")
    return policy


def gateway_loopback(node, display):
    try:
        address = ipv4_socket(node.args[0])
        if ipaddress.IPv4Address(address.split(":")[0]) != ipaddress.IPv4Address("127.0.0.1"):
            raise ValueError()
    except ValueError:
        raise PreviewSourceError(node, f"{display} preview requires a literal 127.0.0.1:port destination") from None
    return address


def application_preview(location, mode, nodes, protocol):
    display = {"fastcgi": "FastCGI", "scgi": "SCGI", "uwsgi": "uWSGI"}[protocol]
    allowed_params = {
        "fastcgi": {"DOCUMENT_ROOT", "SCRIPT_FILENAME", "SCRIPT_NAME", "REDIRECT_STATUS"},
        "scgi": {"SCGI", "SCRIPT_NAME"},
        "uwsgi": {"SCRIPT_NAME"},
    }[protocol]
    modifiers = ("uwsgi_modifier1", "uwsgi_modifier2") if protocol == "uwsgi" else ()
    if mode != "exact":
        raise PreviewSourceError(location, f"{display} preview requires an exact literal location")
    settings, params = {}, {}
    flags = {f"{protocol}_buffering", f"{protocol}_request_buffering"}
    if protocol == "fastcgi":
        flags.add("fastcgi_keep_conn")
    for node in nodes:
        if node.children is not None:
            raise PreviewSourceError(node, f"unsupported {display} preview block")
        if node.name == f"{protocol}_param":
            if (len(node.args) != 2 or node.args[0] not in allowed_params):
                raise PreviewSourceError(node, f"unsupported {display} parameter or modifier")
            name, value = node.args
            if name in params:
                raise PreviewSourceError(node, f"duplicate {display} parameter")
            params[name] = (node, value)
        elif node.name in flags.union(modifiers, {f"{protocol}_pass"}) and len(node.args) == 1:
            if node.name in settings:
                raise PreviewSourceError(node, f"duplicate {display} directive")
            settings[node.name] = node
        else:
            raise PreviewSourceError(node, f"unsupported directive in {display} preview")
    for name in sorted(flags):
        node = settings.get(name)
        if (node is None and name != "fastcgi_keep_conn") or (node and node.args != ["off"]):
            raise PreviewSourceError(node or location, f"{display} preview requires {name} off")
    target = settings[f"{protocol}_pass"]
    address = gateway_loopback(target, display)

    def parameter(name):
        if name not in params:
            raise PreviewSourceError(location, f"{display} preview requires explicit {name}")
        return params[name]

    def literal_path(value):
        return (re.fullmatch(r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", value)
                and all(part not in {".", ".."} for part in value.split("/")))

    if protocol != "fastcgi":
        if protocol == "scgi":
            node, marker = parameter("SCGI")
            if marker != "1":
                raise PreviewSourceError(node, "SCGI preview requires SCGI 1")
        node, name = parameter("SCRIPT_NAME")
        if len(name) > 256 or not literal_path(name):
            raise PreviewSourceError(node, f"{display} SCRIPT_NAME must be a literal absolute URI path")
        application = dict(script_name=name)
        for modifier in modifiers:
            if node := settings.get(modifier):
                value = node.args[0]
                if not re.fullmatch(r"[0-9]{1,3}", value) or int(value) > 255:
                    raise PreviewSourceError(node, f"{modifier} requires a literal integer from 0 to 255")
                application[modifier.removeprefix("uwsgi_")] = int(value)
        return address, application

    node, root = parameter("DOCUMENT_ROOT")
    if len(root) > 1024 or not literal_path(root):
        raise PreviewSourceError(node, "FastCGI DOCUMENT_ROOT must be a literal absolute directory")
    node, filename = parameter("SCRIPT_FILENAME")
    script = filename.removeprefix(root + "/")
    if (not filename.startswith(root + "/") or len(script) > 256
            or not literal_path(filename) or not script.endswith(".php")):
        raise PreviewSourceError(node, "FastCGI SCRIPT_FILENAME must name a fixed PHP script inside DOCUMENT_ROOT")
    node, name = parameter("SCRIPT_NAME")
    if len(name) > 256 or not literal_path(name):
        raise PreviewSourceError(node, "FastCGI SCRIPT_NAME must be a literal absolute URI path")
    node, redirect = parameter("REDIRECT_STATUS")
    if redirect != "200":
        raise PreviewSourceError(node, "FastCGI preview requires REDIRECT_STATUS 200")
    return address, dict(document_root=root, script=script, script_name=name, keep_connection=False)


def memcached_preview(location, mode, nodes):
    if mode != "exact":
        raise PreviewSourceError(location, "Memcached preview requires an exact literal location")
    settings = {}
    for node in nodes:
        if node.children is not None or node.name not in {"set", "memcached_pass"}:
            raise PreviewSourceError(node, "unsupported directive in Memcached preview")
        if node.name in settings:
            raise PreviewSourceError(node, "duplicate Memcached directive or key assignment")
        settings[node.name] = node

    target = settings["memcached_pass"]
    if len(target.args) != 1:
        raise PreviewSourceError(target, "Memcached preview requires one literal destination")
    assignment = settings.get("set")
    if (not assignment or len(assignment.args) != 2 or assignment.args[0] != "$memcached_key"
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,250}", assignment.args[1])):
        raise PreviewSourceError(assignment or location,
                                 "Memcached preview requires one literal ASCII $memcached_key assignment")
    return gateway_loopback(target, "Memcached"), assignment.args[1]


def http_preview(directives, route_mappings):
    http = [d for d in directives if d.name == "http" and d.children is not None and not d.args]
    events = [d for d in directives if d.name == "events" and d.children == [] and not d.args]
    if len(http) != 1 or len(events) > 1 or len(http) + len(events) != len(directives):
        raise ValueError("preview supports one HTTP block and an optional empty events block")
    inherited_names = {"set_real_ip_from", "real_ip_header", "real_ip_recursive", "proxy_socket_keepalive"} | TLS_PREVIEW_DIRECTIVES
    inherited = [node for node in http[0].children if node.name in inherited_names]
    servers = [node for node in http[0].children if node.name not in inherited_names]
    if len(servers) != 1 or servers[0].name != "server" or servers[0].args or servers[0].children is None:
        source = next((node for node in servers if node.name != "server"), http[0])
        raise PreviewSourceError(source, "preview supports one HTTP server and literal inherited TLS or real-IP policy")
    local = {node.name for node in servers[0].children}
    items = [node for node in inherited if node.name not in local] + servers[0].children
    listener, tls = listen_preview(items)
    hosts = server_names(items)
    locations = [node for node in items if node.name == "location"]
    allowed = {"listen", "server_name", "location", "set_real_ip_from", "real_ip_header",
               "real_ip_recursive", "proxy_socket_keepalive"} | TLS_PREVIEW_DIRECTIVES
    unsupported = next((item for item in items if item.name not in allowed), None)
    if not locations or unsupported:
        raise PreviewSourceError(unsupported or servers[0],
                                 "preview supports listen, server_name, literal locations and real-IP or TLS policy")
    config = yaml.safe_load((ROOT / "examples/cauce.yaml").read_text())
    proxy = config["proxy"]
    if listener == proxy["admin"]:
        raise ValueError("preview listener conflicts with the default admin socket")
    proxy.update(listen=listener, routes=[], upstreams=[])
    keepalive = [node for node in inherited if node.name == "proxy_socket_keepalive"]
    policy = http_upstream_preview(keepalive, proxy["limits"])
    local_keepalive = [node for node in servers[0].children if node.name == "proxy_socket_keepalive"]
    policy.update(http_upstream_preview(local_keepalive, proxy["limits"]))
    proxy["http_policy"] = {"upstream": {"socket_keepalive": policy.get("socket_keepalive", "off")}}
    if tls is not None:
        proxy["tls"] = tls
    if identity := real_ip_preview(items):
        proxy["real_ip"] = identity
    endpoints = {}
    paths = set()
    def translate(location, parents, parent_path, depth, inherited_headers, inherited_additions, inherit_mode):
        if depth > 16:
            raise ValueError("preview exceeds the Cauce location nesting limit")
        mode = None
        if len(location.args) == 1:
            mode = "literal_prefix"
        elif len(location.args) == 2:
            mode = {"=": "exact", "^~": "prefix_no_regex"}.get(location.args[0])
        if (mode is None or location.children is None
                or not re.fullmatch(r"/[A-Za-z0-9_~./-]{0,255}", location.args[-1])):
            raise PreviewSourceError(location, "preview requires a literal location")
        path = location.args[-1]
        key = (tuple(parents.values()), path, mode == "exact")
        if (key in paths or "//" in path or any(p in {".", ".."} for p in path.split("/"))
                or (parent_path is not None and not path.startswith(parent_path))):
            raise ValueError("preview requires unique and unambiguous paths")
        paths.add(key)
        children = [node for node in location.children if node.name == "location"]
        if children and mode == "exact":
            raise ValueError("exact locations cannot contain nested locations")
        private = [node for node in location.children if node.name == "internal"]
        if len(private) > 1 or any(node.args or node.children is not None for node in private):
            raise ValueError("internal must appear once without arguments in a location")
        directives = [node for node in location.children if node.name not in
                      {"location", "add_header", "add_header_inherit", "internal"}]
        mode_nodes = [node for node in location.children if node.name == "add_header_inherit"]
        if mode_nodes:
            inherit_mode = one_value(mode_nodes, "add_header_inherit")
            if inherit_mode not in {"on", "off"}:
                raise ValueError("literal response header preview supports inheritance on or off")
        additions = []
        for node in location.children:
            if node.name != "add_header":
                continue
            if node.children is not None or len(node.args) not in (2, 3) or node.args[2:] not in ([], ["always"]):
                raise ValueError("preview supports literal add_header fields with optional always")
            name, value = node.args[:2]
            name = name.lower()
            if (not HEADER_NAME.fullmatch(name) or name in RESERVED_HEADERS
                    or name.startswith(("x-forwarded-", "grpc-", "sec-websocket-"))
                    or "$" in value or any(not 0x20 <= ord(character) <= 0x7e for character in value)):
                raise ValueError("unsafe or dynamic response header addition requires manual mapping")
            additions.append(dict(name=name, value=value, always=len(node.args) == 3))
        if len(additions) > 16 or sum(len(row["name"]) + len(row["value"]) + 4 for row in additions) > 4096:
            raise ValueError("preview response header additions exceed the Cauce edit or byte budget")
        effective_additions = additions or (inherited_additions if inherit_mode == "on" else [])
        application = memcached_key = None
        gateway = next((node for node in directives if node.name in {"fastcgi_pass", "scgi_pass", "uwsgi_pass", "memcached_pass"}), None)
        protocol = "http"
        if gateway:
            if depth or len(directives) != len(location.children):
                unsupported = next((node for node in location.children if node not in directives), location)
                raise PreviewSourceError(unsupported, "application preview requires a standalone location without other policies")
            protocol = gateway.name.removesuffix("_pass")
            if protocol == "memcached":
                address, memcached_key = memcached_preview(location, mode, directives)
            else:
                address, application = application_preview(location, mode, directives, protocol)
        content = empty_gif_preview(directives) or direct_preview(directives)
        directory_policy = {}
        if not content:
            static = static_preview(directives, mode, path)
            if static:
                content, directory_policy = static
        action = None if content else redirect_preview(directives)
        if action is not None and effective_additions:
            raise ValueError("response header additions on redirect actions require manual mapping")
        policy = None
        upstream_policy = {}
        upstreams = []
        if action is None and content is None:
            if gateway is None:
                target = one_value(directives, "proxy_pass")
                upstream_policy = http_upstream_preview(directives, proxy["limits"])
                policy = header_preview([node for node in directives if node.name not in HTTP_UPSTREAM_PREVIEW])
                if not target.startswith("http://"):
                    raise ValueError("preview requires clear HTTP IPv4 upstreams")
                address = ipv4_socket(target.removeprefix("http://"))
            key = (protocol, address)
            if key not in endpoints:
                endpoint = f"origin{len(endpoints) + 1}"
                endpoints[key] = endpoint
                upstream = dict(id=endpoint, address=address, host=address, isolation="migration",
                                connections=32, idle_connections=0 if gateway else 16,
                                failure_backoff_ms="500ms")
                if gateway:
                    upstream["protocol"] = protocol
                proxy["upstreams"].append(upstream)
            upstreams = [endpoints[key]]
        effective_headers = {**inherited_headers, **(policy or {})}
        current = {}
        for host in hosts:
            for authority in (host, f"{host}:{listener.rsplit(':', 1)[1]}"):
                if len(proxy["routes"]) == 1024:
                    raise ValueError("preview exceeds Cauce route capacity")
                row = dict(id=f"route{len(proxy['routes']) + 1}", host=authority, path_prefix=path,
                           path_match=mode, balance="round_robin", upstreams=upstreams)
                if authority in parents:
                    row["parent"] = parents[authority]
                if private:
                    row["internal"] = True
                if application:
                    row["application"] = application
                if memcached_key is not None:
                    row["memcached_key"] = memcached_key
                if content:
                    row["content"] = content
                if action:
                    row["action"] = action
                if directory_policy or upstream_policy:
                    row["http_policy"] = dict(directory_policy)
                    if upstream_policy:
                        row["http_policy"]["upstream"] = upstream_policy
                if effective_headers:
                    row["headers"] = effective_headers if upstreams else {}
                if effective_additions or inherited_additions:
                    row["headers"] = {**row.get("headers", {}), "response_add": effective_additions}
                proxy["routes"].append(row)
                current[authority] = row["id"]
        route_mappings.append({"source": location.source, "line": location.line,
                               "target_routes": list(current.values())})
        for child in children:
            translate(child, current, path, depth + 1, effective_headers, effective_additions, inherit_mode)

    for location in locations:
        translate(location, {}, None, 0, {}, [], "on")
    return config


def stream_address(value):
    if value.startswith("["):
        match = re.fullmatch(r"\[([0-9a-fA-F:]+)\]:([0-9]{1,5})", value)
        if match and 1 <= int(match[2]) <= 65535:
            return f"[{ipaddress.IPv6Address(match[1])}]:{int(match[2])}"
        raise ValueError("preview requires an explicit IPv6 socket address")
    return ipv4_socket(value)


STREAM_TERMINATION_DIRECTIVES = {"ssl_certificate", "ssl_certificate_key", "ssl_protocols", "ssl_alpn"}


def stream_tls_fields(nodes):
    fields = {}
    for node in nodes:
        if node.name not in STREAM_TERMINATION_DIRECTIVES or node.children is not None:
            raise PreviewSourceError(node, "unsupported Stream TLS directive or block")
        if node.name in fields:
            raise PreviewSourceError(node, f"duplicate Stream TLS {node.name} declaration")
        if node.name == "ssl_alpn":
            if (not 1 <= len(node.args) <= 32 or len(set(node.args)) != len(node.args)
                    or any(not 1 <= len(value.encode()) <= 255 or not value.isprintable()
                           or "$" in value or "\\" in value for value in node.args)):
                raise PreviewSourceError(node, "Stream ssl_alpn requires 1 to 32 unique literal IDs of 1 to 255 bytes")
        elif node.name == "ssl_protocols":
            if (not node.args or len(set(node.args)) != len(node.args)
                    or set(node.args) - {"TLSv1.2", "TLSv1.3"}):
                raise PreviewSourceError(node, "Stream TLS preview supports explicit TLSv1.2 and TLSv1.3")
        elif len(node.args) != 1 or not re.fullmatch(r"/[A-Za-z0-9_./-]+", node.args[0]):
            raise PreviewSourceError(node, f"Stream TLS requires one absolute literal {node.name} path")
        fields[node.name] = node
    return fields


def stream_tls_listener(entries, listen, inherited, listeners):
    if listen.args[1:] != ["ssl"]:
        raise PreviewSourceError(listen, "Stream TLS termination requires listen with only the ssl flag")
    local = stream_tls_fields([node for node in entries if node.name not in {"listen", "proxy_pass"}])
    effective = inherited | local
    required = {"ssl_certificate", "ssl_certificate_key", "ssl_protocols", "ssl_alpn"}
    if required - effective.keys():
        missing = ", ".join(sorted(required - effective.keys()))
        raise PreviewSourceError(listen, f"Stream TLS listener requires explicit {missing}")
    try:
        address, tls = listen_preview([listen, *effective.values()])
    except ValueError as error:
        raise PreviewSourceError(listen, str(error)) from None
    proxies = [node for node in entries if node.name == "proxy_pass"]
    try:
        endpoint = stream_address(one_value(proxies, "proxy_pass"))
    except ValueError as error:
        raise PreviewSourceError(proxies[0] if proxies else listen, str(error)) from None
    group = f"stream{len(listeners['upstreams']) + 1}"
    listeners["upstreams"].append({"id": group, "endpoints": [{"address": endpoint}]})
    listeners["tcp"].append({"listen": address, "upstream": group, "tls": tls,
                             "tls_alpn": effective["ssl_alpn"].args})


def stream_preview(block, proxy):
    servers = [node for node in block.children if node.name == "server"]
    if not 1 <= len(servers) <= 64:
        raise ValueError("stream preview requires one to 64 server blocks")
    inherited = stream_tls_fields([node for node in block.children if node.name != "server"])
    listeners = {"upstreams": [], "tcp": [], "udp": [], "tls_passthrough": []}
    for server in servers:
        if server.args or server.children is None:
            raise ValueError("stream preview requires literal server blocks")
        entries = server.children
        found = [node for node in entries if node.name == "listen"]
        if len(found) != 1 or not found[0].args or found[0].children is not None:
            raise PreviewSourceError(found[0] if found else server, "stream preview requires one literal listen per server")
        address, *flags = found[0].args
        if "ssl" in flags or inherited or any(node.name in STREAM_TERMINATION_DIRECTIVES for node in entries):
            stream_tls_listener(entries, found[0], inherited, listeners)
            continue
        allowed_flags = {"udp", "proxy_protocol", "reuseport"}
        if set(flags) - allowed_flags or len(set(flags)) != len(flags):
            raise ValueError("unsupported stream listener option")
        listen = stream_address(address)
        is_udp = "udp" in flags
        options = {}
        if "reuseport" in flags:
            options["reuse_port"] = True
        target = one_value(entries, "proxy_pass")
        if target.startswith("unix:") and not is_udp:
            socket_path = target.removeprefix("unix:")
            if not re.fullmatch(r"/[a-zA-Z0-9/._-]{1,102}", socket_path):
                raise ValueError("stream preview requires an absolute Unix path")
            endpoint = {"unix": socket_path}
        else:
            endpoint = {"address": stream_address(target)}
        group = f"stream{len(listeners['upstreams']) + 1}"
        listeners["upstreams"].append({"id": group, "endpoints": [endpoint]})
        row = {"listen": listen, "upstream": group, "options": options}
        allowed = {"listen", "proxy_pass", "proxy_timeout"}
        if any(node.name == "proxy_timeout" for node in entries):
            options["idle_timeout"] = migration_duration(one_value(entries, "proxy_timeout"))
        if is_udp:
            allowed.add("proxy_responses")
            if "proxy_protocol" in flags or one_value(entries, "proxy_responses") != "1":
                raise ValueError("UDP preview requires the explicit one-response subset")
            destination = "udp"
        else:
            allowed.update({"proxy_connect_timeout", "proxy_half_close", "proxy_protocol",
                            "proxy_protocol_timeout", "set_real_ip_from", "ssl_preread", "preread_timeout"})
            if any(node.name == "proxy_connect_timeout" for node in entries):
                options["connect_timeout"] = migration_duration(one_value(entries, "proxy_connect_timeout"))
            if any(node.name == "proxy_half_close" for node in entries):
                if one_value(entries, "proxy_half_close") != "on":
                    raise ValueError("TCP preview requires half-close behavior enabled")
            if any(node.name == "proxy_protocol" for node in entries):
                if one_value(entries, "proxy_protocol") != "on":
                    raise ValueError("TCP preview supports explicit outbound PROXY v1")
                options["proxy_out"] = "v1"
            trust = [node for node in entries if node.name == "set_real_ip_from"]
            header_timeout = any(node.name == "proxy_protocol_timeout" for node in entries)
            if "proxy_protocol" in flags:
                if not 1 <= len(trust) <= 256 or any(node.children is not None or len(node.args) != 1 for node in trust):
                    raise ValueError("inbound PROXY preview requires explicit trusted IP networks")
                try:
                    networks = list(dict.fromkeys(str(ipaddress.ip_network(node.args[0], strict=False)) for node in trust))
                except ValueError:
                    raise ValueError("inbound PROXY preview requires literal IPv4 or IPv6 networks") from None
                options["proxy_in"] = {"trusted_peers": networks}
                if header_timeout:
                    options["proxy_in"]["header_timeout"] = migration_duration(one_value(entries, "proxy_protocol_timeout"))
            elif trust or header_timeout:
                raise ValueError("PROXY trust and header timeout require inbound PROXY")
            preread = any(node.name == "ssl_preread" for node in entries)
            preread_timeout = any(node.name == "preread_timeout" for node in entries)
            if preread:
                if one_value(entries, "ssl_preread") != "on":
                    raise ValueError("TLS preread preview supports explicit ssl_preread on")
                row.pop("upstream")
                row.update(default_upstream=group, routes=[])
                if preread_timeout:
                    row["preread_timeout"] = migration_duration(one_value(entries, "preread_timeout"))
            elif preread_timeout:
                raise ValueError("preread_timeout requires TLS preread")
            destination = "tls_passthrough" if preread else "tcp"
        if any(node.name not in allowed or node.children is not None for node in entries):
            raise ValueError("stream preview contains an unsupported directive")
        listeners[destination].append(row)
    proxy["stream"] = {key: rows for key, rows in listeners.items() if rows}


def duration_milliseconds(value):
    if isinstance(value, int):
        return value
    amount, unit = re.fullmatch(r"([0-9]+)(ms|s|m|h)", value).groups()
    return int(amount) * {"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000}[unit]


def migration_duration(value):
    match = re.fullmatch(r"([0-9]{1,8})(ms|s|m|h)?", value)
    if not match:
        raise ValueError("preview requires a positive duration")
    amount, unit = int(match[1]), match[2] or "s"
    if not 1 <= amount * {"ms":1, "s":1000, "m":60_000, "h":3_600_000}[unit] <= 86_400_000:
        raise ValueError("preview duration is out of range")
    return f"{amount}{unit}"


class PreviewSourceError(ValueError):
    def __init__(self, node, message):
        super().__init__(message)
        self.location = {"source": node.source, "line": node.line}


def mail_fields(nodes, allowed):
    fields = {}
    for node in nodes:
        if node.name not in allowed or node.children is not None:
            name = node.name if IDENTIFIER.fullmatch(node.name) else "<unknown>"
            raise PreviewSourceError(node, f"unsupported Mail directive or block: {name}")
        if node.name in fields or not node.args or any("$" in value or "\\" in value for value in node.args):
            raise PreviewSourceError(node, f"Mail preview requires one literal {node.name} declaration")
        if node.name not in {"listen", "smtp_auth"} and len(node.args) != 1:
            raise PreviewSourceError(node, f"Mail preview requires one value for {node.name}")
        if node.name == "starttls" and node.args[0] not in {"only", "off", "on"}:
            raise PreviewSourceError(node, "unsupported Mail starttls value")
        if node.name == "xclient" and node.args != ["off"]:
            raise PreviewSourceError(node, "Mail preview supports only explicit xclient off")
        fields[node.name] = node
    return fields


def smtp_inputs(path, block):
    if path is None:
        raise PreviewSourceError(block, "Mail preview requires --smtp-inputs with explicit certificates, auth HTTP and backend allowlists")

    def unique_object(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate SMTP input")
        return result

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("SMTP inputs must be a regular file")
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("SMTP inputs exceed the byte limit")
        settings = json.loads(data, object_pairs_hook=unique_object)
    except (OSError, ValueError, RecursionError):
        raise PreviewSourceError(block, "cannot read a bounded, unambiguous SMTP inputs JSON object") from None
    if not isinstance(settings, dict):
        raise PreviewSourceError(block, "SMTP inputs must map listeners to explicit settings")
    return settings


def smtp_absolute_path(value):
    return isinstance(value, str) and re.fullmatch(r"/[A-Za-z0-9/._-]{1,1023}", value) is not None


def smtp_dns_name(value):
    if not isinstance(value, str) or not value.isascii() or len(value) > 253:
        return False
    labels = value.lower().split(".")
    return all(map(DNS_LABEL.fullmatch, labels)) and not labels[-1].isdigit()


def smtp_backends(targets, node):
    if not isinstance(targets, list) or not 1 <= len(targets) <= 64:
        raise PreviewSourceError(node, "SMTP inputs require a nonempty explicit backend allowlist")
    backends = []
    seen = set()
    for target in targets:
        address_input = target.get("address") if isinstance(target, dict) else target
        try:
            if not isinstance(address_input, str):
                raise ValueError
            address = stream_address(address_input)
            ip = ipaddress.ip_address(address.rsplit(":", 1)[0].strip("[]"))
            if ip.is_unspecified or ip.is_multicast or getattr(ip, "ipv4_mapped", None) or address in seen:
                raise ValueError
        except ValueError:
            raise PreviewSourceError(node, "SMTP backend preview requires distinct literal unicast IP:port sockets") from None
        seen.add(address)
        if isinstance(target, str):
            if not ip.is_loopback:
                raise PreviewSourceError(node, "non-loopback SMTP backend requires explicit TLS settings")
            backends.append({"address": address})
            continue
        if set(target) - {"address", "tls_mode", "tls"}:
            raise PreviewSourceError(node, "unsupported SMTP backend input field")
        tls = target.get("tls")
        if not isinstance(tls, dict):
            raise PreviewSourceError(node, "SMTP backend requires explicit TLS settings")
        if target.get("tls_mode") != "implicit":
            raise PreviewSourceError(node, "SMTP backend preview requires explicit tls_mode implicit")
        if set(tls) - {"ca_file", "server_name"}:
            raise PreviewSourceError(node, "unsupported SMTP backend TLS input field")
        if not smtp_absolute_path(tls.get("ca_file")):
            raise PreviewSourceError(node, "SMTP backend TLS requires an explicit absolute ca_file")
        if not smtp_dns_name(tls.get("server_name")):
            raise PreviewSourceError(node, "SMTP backend TLS requires an explicit DNS server_name")
        backends.append({"address": address, "tls_mode": "implicit",
                         "tls": {"ca_file": tls["ca_file"], "server_name": tls["server_name"].lower()}})
    return backends


def smtp_listener_inputs(settings, node):
    fields = {"cert_file", "key_file", "auth_http", "backends"}
    if not isinstance(settings, dict) or set(settings) != fields:
        raise PreviewSourceError(node, "SMTP listener requires explicit cert_file, key_file, auth_http and backends")
    for name in ("cert_file", "key_file"):
        value = settings[name]
        if not smtp_absolute_path(value):
            raise PreviewSourceError(node, f"SMTP inputs require a literal absolute {name} path")
    auth = settings["auth_http"]
    try:
        if not isinstance(auth, str) or not re.fullmatch(r"[!-~]{1,2048}", auth):
            raise ValueError
        url = urlsplit(auth)
        if (not url.hostname or url.username is not None or url.password is not None
                or any(char in auth for char in "?#$\\") or url.port == 0
                or url.scheme not in {"https", "http"}
                or (url.scheme == "http" and not ipaddress.ip_address(url.hostname).is_loopback)):
            raise ValueError
    except ValueError:
        raise PreviewSourceError(node, "SMTP auth_http requires a literal HTTPS URL or loopback HTTP URL without credentials, query or fragment") from None
    return {"tls": {name: settings[name] for name in ("cert_file", "key_file")},
            "auth_http": auth, "backends": smtp_backends(settings["backends"], node)}


def mail_preview(directives, block, inputs_path, mail_mappings):
    other = [node for node in directives if node is not block]
    for node in other:
        if node.name != "events" or node.args or node.children != [] or len(other) > 1:
            raise PreviewSourceError(node, "SMTP preview supports one Mail block and optional empty events")
    if block.args or block.children is None:
        raise PreviewSourceError(block, "SMTP preview requires a literal Mail block")
    servers = [node for node in block.children if node.name == "server"]
    if not 1 <= len(servers) <= 16:
        raise PreviewSourceError(block, "SMTP preview requires one to 16 server blocks")
    allowed = {"starttls", "server_name", "smtp_auth", "ssl_certificate", "ssl_certificate_key",
               "auth_http", "xclient"}
    inherited = mail_fields([node for node in block.children if node.name != "server"], allowed)
    config = yaml.safe_load((ROOT / "examples/mail.yaml").read_text())
    proxy = config["proxy"]
    proxy["mail"] = []
    settings = None
    seen = set()
    for server in servers:
        if server.args or server.children is None:
            raise PreviewSourceError(server, "SMTP preview requires a literal server block")
        local = mail_fields(server.children, allowed | {"listen", "protocol"})
        effective = inherited | local
        if "protocol" not in local or local["protocol"].args != ["smtp"]:
            raise PreviewSourceError(local.get("protocol", server), "Mail preview requires explicit protocol smtp")
        listen = local.get("listen")
        if listen is None or listen.args[1:] not in ([], ["ssl"]):
            raise PreviewSourceError(listen or server, "SMTP preview supports a literal listen with optional ssl")
        try:
            address = stream_address(listen.args[0])
            ip = ipaddress.ip_address(address.rsplit(":", 1)[0].strip("[]"))
            if ip.is_unspecified or ip.is_multicast or getattr(ip, "ipv4_mapped", None):
                raise ValueError
        except ValueError:
            raise PreviewSourceError(listen, "SMTP preview requires an explicit unicast IP:port listener") from None
        if address in seen or address == proxy["admin"]:
            raise PreviewSourceError(listen, "SMTP listener duplicates another preview socket")
        seen.add(address)
        starttls = effective.get("starttls")
        mode = starttls.args[0] if starttls else "off"
        implicit = listen.args[1:] == ["ssl"]
        if (mode, implicit) not in {("only", False), ("off", True)}:
            raise PreviewSourceError(starttls or listen, "SMTP preview supports starttls only or listen ssl with effective starttls off")
        identity = effective.get("server_name")
        hostname = identity.args[0] if identity else ""
        if not smtp_dns_name(hostname):
            raise PreviewSourceError(identity or server, "SMTP preview requires an explicit literal DNS server_name")
        auth = effective.get("smtp_auth")
        mechanisms = [value.lower() for value in auth.args] if auth else []
        if not mechanisms or set(mechanisms) - {"plain", "login"} or len(mechanisms) != len(set(mechanisms)):
            raise PreviewSourceError(auth or server, "SMTP preview requires explicit unique smtp_auth plain or login")
        if settings is None:
            settings = smtp_inputs(inputs_path, block)
        explicit = smtp_listener_inputs(settings.get(address), listen)
        tls_mode = "implicit" if implicit else "starttls"
        proxy["mail"].append({"listen": address, "protocol": "smtp", "server_name": hostname.lower(),
                              "tls_mode": tls_mode, "auth_mechanisms": mechanisms, **explicit})
        mode_source = starttls or listen
        mail_mappings.append({"source": listen.source, "line": listen.line, "listener": address,
                              "tls_mode": tls_mode, "mode_source": mode_source.source,
                              "mode_line": mode_source.line,
                              "mode_origin": "default" if starttls is None else
                                             "local" if "starttls" in local else "inherited"})
    if settings.keys() != seen:
        raise PreviewSourceError(block, "SMTP inputs must name exactly the preview listeners")
    return config


def preview(directives, route_mappings, mail_mappings, smtp_inputs_path):
    mail = next((node for node in directives if node.name == "mail"), None)
    if mail:
        return mail_preview(directives, mail, smtp_inputs_path, mail_mappings)
    streams = [node for node in directives if node.name == "stream"]
    if not streams:
        return http_preview(directives, route_mappings)
    if len(streams) != 1 or streams[0].args or streams[0].children is None:
        raise ValueError("preview requires one Stream block")
    other = [node for node in directives if node is not streams[0]]
    if all(node.name == "events" and node.children == [] and not node.args for node in other) and len(other) <= 1:
        config = yaml.safe_load((ROOT / "examples/cauce.yaml").read_text())
        for key in ("listen", "upstreams", "routes"):
            config["proxy"].pop(key)
    else:
        config = http_preview(other, route_mappings)
    stream_preview(streams[0], config["proxy"])
    return config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--preview", type=Path, help="Write a new review-only Cauce YAML file for the supported subset")
    parser.add_argument("--include-root", type=Path, help="Expand local includes rooted at the NGINX configuration prefix")
    parser.add_argument("--validate-bin", type=Path, help="Validate generated YAML with this Cauce binary before publishing")
    parser.add_argument("--smtp-inputs", type=Path, help="Read explicit SMTP inputs by listener from a local JSON file")
    args = parser.parse_args()
    try:
        directives, files, includes = expanded_config(args.config, args.include_root)
    except (OSError, UnicodeError, ValueError) as error:
        if isinstance(error, UnicodeError):
            diagnostic = "invalid UTF-8"
        elif isinstance(error, OSError):
            diagnostic = "cannot read configuration input"
        else:
            diagnostic = str(error)
        print(json.dumps({"status": "invalid", "diagnostic": diagnostic}, indent=2))
        return 2
    matrix = yaml.safe_load((ROOT / "compatibility/nginx-oss.yaml").read_text())
    report = {"nginx_reference": matrix["reference"]["version"],
              "directives": list(audit(directives, inventory(matrix))),
              "files": files, "includes": includes, "variable_uses": list(variable_uses(directives)),
              "semantic_differences": [
                  "Cauce routes on the raw URI path. NGINX normalizes URIs. Regex and named locations require manual migration.",
                  "The preview matches explicit server names with the listener port or no port. NGINX also has default-server behavior.",
                  "The preview supplies Cauce defaults for budgets, logging and timeouts. Uploads and responses stream.",
                  "Application gateways use bounded fixed CGI mapping. Verify script paths, modifiers, request lengths and protocol-specific pooling manually.",
                  "Mail preview requires explicit TLS and allowlisted origins. Review auth_http escaping, supported authentication mechanisms and plaintext policy.",
                  "Stream previews use literal origins, TCP half-close, and UDP response credit. Review session limits and restart requirements.",
                  "Forwarded identity and upstream HTTP Host follow Cauce policy. The preview uses explicit local upstream addresses.",
                  "Static proxy header policies omit implicit hide rules and accept location-local settings.",
                  "Preview inheritance covers literal real-IP and TLS policy and ordinary proxy header rules across literal children. Other inherited settings require review.",
                  "Static file previews bind literal directories with symlinks and hidden files denied by default. Index handling stays inside the selected document root.",
                  "Local return redirects use origin-relative Location. Check NGINX absolute_redirect behavior.",
                  "Return body previews support a bounded set of bare request variables. Review raw URI and rewrite behavior.",
                  "TLS previews use one server certificate and rustls defaults for chain verification and resumption. Review SNI mappings and required client certificates.",
                  "Review socket exposure and the loopback admin listener before deployment.",
              ]}
    if args.preview and (blockers := http_preview_blockers(report["directives"])):
        report["preview"] = {"status": "unavailable", "confidence": "unsupported_subset",
                             **blockers[0], "blockers": blockers}
    elif args.preview:
        try:
            route_mappings, mail_mappings = [], []
            config = preview(directives, route_mappings, mail_mappings, args.smtp_inputs)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.preview.parent,
                                             prefix=".cauce-preview-", suffix=".yaml") as output:
                yaml.safe_dump(config, output, sort_keys=False)
                output.flush()
                if args.validate_bin:
                    validation = subprocess.run([str(args.validate_bin.resolve()), "check", output.name],
                                                capture_output=True, timeout=15, check=False)
                    if validation.returncode:
                        reason = "generated configuration was rejected by cauce check"
                        if any("tls_alpn" in row for row in config["proxy"].get("stream", {}).get("tcp", [])):
                            source = next(node for node in directives if node.name == "stream")
                            raise PreviewSourceError(source, reason)
                        raise ValueError(reason)
                os.link(output.name, args.preview)
            proxy = config["proxy"]
            web = any(route.get("content", {}).get("type") == "static" for route in proxy.get("routes", []))
            stream = "stream" in proxy
            application = any("application" in route or "memcached_key" in route for route in proxy.get("routes", []))
            profiles = [name for name, present in (("web", web), ("network", stream),
                                                  ("application", application)) if present]
            profile = "full" if mail_mappings or len(profiles) > 1 else next(iter(profiles), "core")
            report["preview"] = {"status": "generated_for_review", "confidence": "manual_review",
                                 "minimum_distribution_profile": profile,
                                 "route_mappings": route_mappings,
                                 "validation": ["cauce", "check", str(args.preview)],
                                 "validated": args.validate_bin is not None}
            if mail_mappings:
                report["preview"]["mail_mappings"] = mail_mappings
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            if isinstance(error, FileExistsError):
                reason = "output path already exists"
            elif isinstance(error, OSError):
                reason = "cannot write preview or run validation"
            elif isinstance(error, subprocess.TimeoutExpired):
                reason = "Cauce validation timed out"
            else:
                reason = str(error)
            report["preview"] = {"status": "unavailable", "confidence": "unsupported_subset",
                                 "diagnostic": reason}
            if isinstance(error, PreviewSourceError):
                report["preview"].update(error.location)
    print(json.dumps(report, indent=2))
    if args.preview and report["preview"]["status"] != "generated_for_review":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
