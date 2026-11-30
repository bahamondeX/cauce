#!/usr/bin/env python3
"""Export every pinned NGINX registration into a reviewable JSONL backlog."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = runpy.run_path(str(ROOT / "scripts/nginx-inventory.py"))
OUTPUT = ROOT / "compatibility/nginx-gap-backlog.jsonl"

# These are bounded preview translations. Scope and argument restrictions
# continue to be enforced by nginx-migration-report.py before emitting YAML.
TRANSLATIONS = {
    "ngx_http_core_module": {"listen", "server", "server_name", "location", "root", "alias",
                             "try_files", "internal"},
    "ngx_http_index_module": {"index"},
    "ngx_http_random_index_module": {"random_index"},
    "ngx_http_autoindex_module": {"autoindex", "autoindex_exact_size", "autoindex_format", "autoindex_localtime"},
    "ngx_http_empty_gif_module": {"empty_gif"},
    "ngx_http_proxy_module": {"proxy_pass", "proxy_set_header", "proxy_hide_header",
                              "proxy_connect_timeout", "proxy_request_buffering", "proxy_buffering"},
    "ngx_http_realip_module": {"set_real_ip_from", "real_ip_header", "real_ip_recursive"},
    "ngx_stream_core_module": {"listen", "server"},
    "ngx_stream_proxy_module": {"proxy_pass", "proxy_connect_timeout", "proxy_timeout",
                               "proxy_half_close", "proxy_buffer_size"},
    "ngx_stream_upstream_module": {"upstream", "server"},
}

# Track behavior-level evidence independently of whole directive equivalence.
EVIDENCE = {
    "routing": ("ngx_http_core_module", "listen server server_name location"),
    "headers": ("ngx_http_proxy_module", "proxy_set_header proxy_hide_header"),
    "content": ("ngx_http_core_module", "root alias try_files"),
    "dns": ("ngx_http_core_module", "resolver resolver_timeout"),
    "stream-dns": ("ngx_stream_core_module", "resolver resolver_timeout"),
    "stream-tls": ("ngx_stream_ssl_module", "ssl_certificate ssl_certificate_key ssl_client_certificate ssl_verify_client"),
    "stream-backend-tls": ("ngx_stream_proxy_module", "proxy_ssl proxy_ssl_name proxy_ssl_server_name proxy_ssl_verify proxy_ssl_trusted_certificate proxy_ssl_certificate proxy_ssl_certificate_key"),
    "cache": ("ngx_http_proxy_module", "proxy_cache proxy_cache_background_update proxy_cache_revalidate"),
    "disk-cache": ("ngx_http_proxy_module", "proxy_cache_path"),
    "nested-locations": ("ngx_http_core_module", "location"),
    "header-inheritance": ("ngx_http_headers_filter_module", "add_header add_header_inherit"),
    "http-origin-sni": ("ngx_http_proxy_module", "proxy_ssl_server_name"),
    "http-address-access": ("ngx_http_access_module", "allow deny"),
}
FILES = {
    "routing": ("shared cases", "bench/program/evidence/milestone-4/nginx-differential.jsonl"),
    "headers": ("shared cases", "bench/program/evidence/milestone-4/nginx-differential.jsonl"),
    "content": ("shared cases", "bench/program/evidence/milestone-6/nginx-content.jsonl"),
    "dns": ("Cauce fixture", "bench/program/evidence/milestone-9/9a-dns-sockets.log"),
    "stream-dns": ("Cauce fixture", "bench/program/evidence/milestone-9/9a-dns-sockets.log"),
    "stream-tls": ("shared cases", "bench/program/evidence/milestone-9/stream-tls-sockets.log"),
    "stream-backend-tls": ("shared cases", "bench/program/evidence/milestone-9/stream-tls-sockets.log"),
    "cache": ("Cauce fixture", "bench/program/evidence/milestone-9/swr-sockets.log"),
    "disk-cache": ("Cauce fixture", "bench/program/evidence/milestone-9/disk-sockets.log"),
    "nested-locations": ("shared cases", "bench/program/evidence/milestone-10/differential-nested.json"),
    "header-inheritance": ("shared cases", "bench/program/evidence/milestone-10/differential-final.json"),
    "http-origin-sni": ("shared cases", "bench/program/evidence/milestone-10/differential-http-sni.json"),
    "http-address-access": ("shared cases", "bench/program/evidence/milestone-10/differential-final.json"),
}

REVIEWED = {
    **{("ngx_http_access_module", name): {
        "arguments": ["IPv4, IPv6, CIDR, all or unix:"],
        "default": "Decline when no rule matches.",
        "inheritance": "A local declaration replaces the inherited address lists.",
        "source_functions": ["ngx_http_access_rule", "ngx_http_access_merge_loc_conf", "ngx_http_access_handler"],
    } for name in ("allow", "deny")},
    ("ngx_http_auth_request_module", "auth_request_set"): {
        "arguments": ["Variable name and complex child expression."],
        "default": "No assignment.",
        "inheritance": "Unset assignment lists inherit; local declarations replace.",
        "source_functions": ["ngx_http_auth_request_set", "ngx_http_auth_request_set_variables", "ngx_http_auth_request_merge_conf"],
    },
    ("ngx_http_headers_filter_module", "expires"): {
        "arguments": ["off, epoch, max, signed duration, modified offset, daily time or complex value."],
        "default": "off",
        "inheritance": "Unset policy inherits all expiration settings.",
        "source_functions": ["ngx_http_headers_expires", "ngx_http_parse_expires", "ngx_http_set_expires"],
    },
    **{("ngx_http_headers_filter_module", name): {
        "arguments": ["Field and complex value with optional always."] if name == "add_trailer" else ["on, off or merge"],
        "default": "No fields. Default list inheritance on.",
        "inheritance": "Independent trailer list with local entries before inherited entries in merge mode.",
        "source_functions": ["ngx_http_headers_merge_conf", "ngx_http_trailers_filter"],
    } for name in ("add_trailer", "add_trailer_inherit")},
    **{("ngx_http_sub_filter_module", name): {
        "arguments": arguments,
        "default": default,
        "inheritance": "A declared pair list replaces the parent. Unset flags and media selection inherit independently.",
        "source_functions": ["ngx_http_sub_merge_conf", "ngx_http_sub_header_filter", "ngx_http_sub_parse"],
    } for name, arguments, default in (
        ("sub_filter", ["Complex search and replacement strings."], "No pairs."),
        ("sub_filter_once", ["on or off"], "on"),
        ("sub_filter_last_modified", ["on or off"], "off"),
        ("sub_filter_types", ["One or more media types or an initial wildcard."], "text/html"),
    )},
    **{("ngx_http_ssi_filter_module", name): {
        "arguments": arguments,
        "default": default,
        "inheritance": "Unset SSI settings inherit independently.",
        "source_functions": ["ngx_http_ssi_merge_conf", "ngx_http_ssi_header_filter"],
    } for name, arguments, default in (
        ("ssi", ["on or off"], "off"),
        ("ssi_silent_errors", ["on or off"], "off"),
        ("ssi_last_modified", ["on or off"], "off"),
        ("ssi_types", ["One or more response media types."], "text/html"),
        ("ssi_value_length", ["Size of a parsed value."], "255 bytes"),
    )},
    **{
        ("ngx_http_autoindex_module", name): {
            "arguments": arguments,
            "default": default,
            "inheritance": "Each unset field inherits independently from its enclosing context.",
            "source_functions": ["ngx_http_autoindex_merge_loc_conf", "ngx_http_autoindex_handler", renderer],
        }
        for name, arguments, default, renderer in (
            ("autoindex", ["on", "off"], "off", "ngx_http_autoindex_handler"),
            ("autoindex_exact_size", ["on", "off"], "on", "ngx_http_autoindex_html"),
            ("autoindex_format", ["html", "xml", "json", "jsonp"], "html", "ngx_http_autoindex_json"),
            ("autoindex_localtime", ["on", "off"], "off", "ngx_http_autoindex_html"),
        )
    },
    ("ngx_http_index_module", "index"): {
        "arguments": ["Ordered filenames or complex values. An absolute index is an internal URI destination."],
        "default": "index.html",
        "inheritance": "An undeclared candidate list inherits its parent's list; a list declared at this level replaces it.",
        "source_functions": ["ngx_http_index_set_index", "ngx_http_index_merge_loc_conf", "ngx_http_index_handler"],
    },
    ("ngx_http_random_index_module", "random_index"): {
        "arguments": ["on", "off"],
        "default": "off",
        "inheritance": "An unset location inherits the enclosing location's flag.",
        "source_functions": ["ngx_http_random_index_merge_loc_conf", "ngx_http_random_index_handler"],
    },
    ("ngx_http_empty_gif_module", "empty_gif"): {
        "arguments": ["no arguments"],
        "default": "No GIF content handler is active.",
        "inheritance": "The selected content handler belongs to the declaring location.",
        "source_functions": ["ngx_http_empty_gif", "ngx_http_empty_gif_handler", "ngx_http_send_response"],
    },
    ("ngx_http_core_module", "internal"): {
        "arguments": ["no arguments"],
        "default": "External requests are allowed unless the enclosing location inherited internal.",
        "inheritance": "An unset location inherits the nearest declared flag.",
        "source_functions": ["ngx_http_core_internal", "ngx_http_core_merge_loc_conf", "ngx_http_core_find_config_phase"],
    },
    ("ngx_http_core_module", "satisfy"): {
        "arguments": ["all or any"], "default": "all",
        "inheritance": "Inherits the enclosing context's mode when unset.",
        "source_functions": ["ngx_http_core_merge_loc_conf", "ngx_http_core_access_phase"],
    },
    ("ngx_http_core_module", "limit_except"): {
        "arguments": ["one or more of GET HEAD POST PUT DELETE MKCOL COPY MOVE OPTIONS PROPFIND PROPPATCH LOCK UNLOCK PATCH",
                      "block of method-scoped directives"],
        "default": "The normal location configuration applies to every method.",
        "inheritance": "Builds a separate configuration from this location through each module's merge callbacks. Listing GET also exempts HEAD.",
        "source_functions": ["ngx_http_core_limit_except", "ngx_http_update_location_config"],
    },
    ("ngx_http_proxy_module", "proxy_ssl_server_name"): {
        "arguments": ["on or off"], "default": "off",
        "inheritance": "An unset value inherits from the enclosing HTTP, server or location configuration.",
        "source_functions": ["ngx_http_proxy_merge_loc_conf", "ngx_http_upstream_ssl_name"],
    },
    ("ngx_http_core_module", "location"): {
        "arguments": ["optional =, ^~, ~ or ~* modifier", "URI prefix, regex or named location"],
        "default": "The server's root location configuration is used when no location matches.",
        "inheritance": "Location matching selects a scope. Individual modules merge configuration through their own callbacks.",
        "source_functions": ["ngx_http_core_location", "ngx_http_core_find_location"],
    },
    ("ngx_http_headers_filter_module", "add_header"): {
        "arguments": ["field", "value (literal or expression)", "optional always"],
        "default": "No additional field.",
        "inheritance": "Inherit the parent collection without local entries when add_header_inherit is on. The merge and off modes change this behavior.",
        "source_functions": ["ngx_http_headers_filter", "ngx_http_headers_merge_conf"],
    },
    ("ngx_http_headers_filter_module", "add_header_inherit"): {
        "arguments": ["on, off or merge"], "default": "on",
        "inheritance": "An unset mode inherits the nearest parent mode.",
        "source_functions": ["ngx_http_headers_merge_conf"],
    },
    ("ngx_http_proxy_module", "proxy_set_header"): {
        "arguments": ["field", "value (literal or variable expression)"],
        "default": ["Host $proxy_internal_host", "Connection empty", "Content-Length $proxy_internal_body_length",
                    "Transfer-Encoding $proxy_internal_chunked", "TE empty", "Keep-Alive empty", "Expect empty",
                    "Upgrade empty"],
        "inheritance": "Inherit the parent collection only when this context declares no proxy_set_header entries. Implicit proxy headers are added during initialization.",
        "source_functions": ["ngx_http_proxy_merge_loc_conf", "ngx_http_proxy_init_headers"],
    },
    ("ngx_http_proxy_module", "proxy_hide_header"): {
        "arguments": ["field"],
        "default": ["Date", "Server", "X-Pad", "X-Accel-Expires", "X-Accel-Redirect", "X-Accel-Limit-Rate",
                    "X-Accel-Buffering", "X-Accel-Charset"],
        "inheritance": "An undeclared custom hide list inherits from the parent. The effective hide set also incorporates built-in defaults and proxy_pass_header exceptions.",
        "source_functions": ["ngx_http_proxy_merge_loc_conf", "ngx_http_upstream_hide_headers_hash"],
    },
}
for protocol in ("proxy", "grpc", "fastcgi", "uwsgi", "scgi"):
    REVIEWED[(f"ngx_http_{protocol}_module", f"{protocol}_socket_keepalive")] = {
        "arguments": ["one on or off flag"],
        "default": "off",
        "inheritance": "Inherits the nearest declaration in HTTP, server or location context.",
        "source_functions": ["ngx_conf_set_flag_slot", f"ngx_http_{protocol}_merge_loc_conf",
                             "ngx_http_upstream_connect", "ngx_event_connect_peer"],
    }

for protocol in ("fastcgi", "scgi", "uwsgi"):
    REVIEWED[f"ngx_http_{protocol}_module", f"{protocol}_read_timeout"] = {
        "arguments": ["one duration parsed by ngx_conf_set_msec_slot"],
        "default": "60000 ms",
        "inheritance": "Inherit the enclosing HTTP, server or location duration when unset.",
        "source_functions": [f"ngx_http_{protocol}_merge_loc_conf", "ngx_http_upstream_process_header",
                             "ngx_http_upstream_process_upstream", "ngx_http_upstream_process_non_buffered_request"],
    }
for rule in ("allow", "deny"):
    REVIEWED["ngx_http_access_module", rule] = {
        "arguments": ["IPv4 or IPv6 address or CIDR", "all", "unix: on Unix-domain-capable builds"],
        "default": "No access-handler decision without a matching rule.",
        "inheritance": "Inherit the complete parent rule sets only when this scope declares no allow or deny rules.",
        "source_functions": ["ngx_http_access_rule", "ngx_http_access_merge_loc_conf", "ngx_http_access_handler"],
    }

ACME_REVIEW = {
    "acme_issuer": ("issuer name and block", "None", "partial", "One global proxy.acme issuer. The add-on can name multiple issuers."),
    "acme_shared_zone": ("zone=name:size", "ngx_acme_shared, 256 KiB", "mapped_unimplemented",
                         "Cauce uses bounded in-process state. No named shared memory zone or byte-size equivalent is exposed."),
    "acme_certificate": ("issuer, optional identifiers and key algorithm/size", "None", "partial",
                         "Explicit SAN groups in proxy.acme.certificates. Issuer selection, implicit server_name identifiers and key policy differ."),
    "uri": ("ACME directory URL", "Required", "partial", "proxy.acme.directory requires HTTPS and excludes user credentials."),
    "account_key": ("algorithm and size or key file", "No directive default", "partial",
                    "Cauce generates and persists the account key. Import and algorithm choices remain unsupported."),
    "challenge": ("http-01, tls-alpn-01 or their aliases", "http-01", "partial",
                  "Cauce HTTP-01 uses a cleartext listener. No TLS-ALPN-01 selection is exposed."),
    "common_name_in_csr": ("on or off", "off", "mapped_unimplemented",
                           "No setting controls adding the first identifier as the CSR common name."),
    "contact": ("contact URL", "No contact", "partial",
                "proxy.acme.contact accepts a single explicit mailto URL."),
    "external_account_key": ("key identifier and file or inline key", "None", "mapped_unimplemented",
                             "There is no external account binding configuration."),
    "preferred_chain": ("issuer common name", "Server-selected chain", "mapped_unimplemented",
                        "No alternate chain selection policy is exposed."),
    "profile": ("profile name and optional require", "Server default", "mapped_unimplemented",
                "No profile negotiation or require flag is exposed."),
    "ssl_trusted_certificate": ("PEM bundle path", "System roots", "partial",
                                "proxy.acme.directory_ca_file supplies a separate trust bundle for the directory client."),
    "ssl_verify": ("on or off", "on", "partial",
                   "Cauce verifies the directory TLS peer. Disabling verification has no mapping."),
    "state_path": ("directory or off", "acme_<issuer>", "partial",
                   "proxy.acme.state_dir requires an explicit private absolute directory. Memory-only issuer state remains unsupported."),
    "accept_terms_of_service": ("no arguments", "Terms unaccepted", "partial",
                                "proxy.acme.accept_terms must be true before account registration."),
}

PLATFORMS = {
    "ngx_epoll_module": "Linux epoll",
    "ngx_kqueue_module": "BSD and Darwin kqueue",
    "ngx_eventport_module": "illumos/Solaris event ports",
    "ngx_devpoll_module": "illumos/Solaris /dev/poll",
    "ngx_iocp_module": "Windows IOCP",
    "ngx_quic_bpf_module": "Linux eBPF",
    "ngx_win32_select_module": "Windows select",
    "ngx_win32_poll_module": "Windows WSAPoll",
}
LIFECYCLE = {
    "--build": "Cargo package metadata and build artifact provenance",
    "--builddir": "Cargo --target-dir",
    "--conf-path": "Cauce CLI configuration path",
    "--crossbuild": "Cargo target triples and the checksummed multiarch build runner",
    "--error-log-path": "Process stderr and service-manager redirection",
    "--group": "Operating-system service or container identity",
    "--help": "Cargo or build tool help",
    "--http-log-path": "proxy.logs.path",
    "--prefix": "Installation packaging and working directory",
    "--sbin-path": "Installation packaging",
    "--user": "Operating-system service or container identity",
    "--with-cc": "Target linker and native build CC configuration",
    "--with-cc-opt": "Native build CFLAGS and rustc target flags",
    "--with-cpu-opt": "rustc target-cpu and target-feature",
    "--with-ld-opt": "Target linker flags",
    "--with-threads": "Tokio workers and bounded blocking operations",
    "--with-ipv6": "OS IPv6 sockets and dual-stack configuration",
    "--with-debug": "Cargo development profile, RUST_LOG-independent diagnostics",
}
PLATFORM_FLAGS = {
    "--test-build-devpoll": "illumos/Solaris",
    "--test-build-epoll": "Linux",
    "--test-build-eventport": "illumos/Solaris",
    "--test-build-solaris-sendfilev": "illumos/Solaris",
    "--with-select_module": "platform-specific select implementation",
    "--without-select_module": "platform-specific select implementation",
    "--with-poll_module": "platform-specific poll implementation",
    "--without-poll_module": "platform-specific poll implementation",
    "--without-quic_bpf_module": "Linux eBPF",
}
SUBSTITUTE = {
    "--with-openssl": "rustls with ring",
    "--with-openssl-opt": "rustls compile and runtime TLS policy",
    "--with-pcre": "bounded Rust regex subset",
    "--with-pcre-jit": "bounded Rust regex without PCRE JIT",
    "--with-pcre-opt": "bounded Rust regex subset",
    "--without-pcre": "Regex evaluation is part of routing",
    "--without-pcre2": "Regex evaluation is part of routing",
    "--with-zlib": "async-compression and zlib-rs",
    "--with-zlib-opt": "Cargo compressor dependency features",
    "--with-zlib-asm": "Compressor crate architecture selection",
}
MODULE_ALIASES = {
    "--with-mail": "ngx_mail_core_module",
    "--with-imap": "ngx_mail_imap_module",
    "--with-imap_ssl_module": "ngx_mail_ssl_module",
    "--with-stream": "ngx_stream_core_module",
    "--without-http-cache": "ngx_http_proxy_module",
    "--without-http": "ngx_http_core_module",
    "--without-http_upstream_sticky": "ngx_http_upstream_sticky_module",
}


def priority(module, directive=""):
    if directive in {"resolver", "resolver_timeout", "proxy_cache_path", "proxy_cache_background_update",
                     "proxy_next_upstream", "include", "satisfy", "limit_except"} or module in {
                         "ngx_stream_ssl_module", "ngx_http_ssl_module"}:
        return "P0"
    if module.startswith(("ngx_http_core", "ngx_http_proxy", "ngx_http_upstream", "ngx_stream", "ngx_mail")):
        return "P1"
    return "P2"


def configure(option, modules, mappings):
    name = option.split("=", 1)[0]
    module = MODULE_ALIASES.get(name)
    if module is None:
        candidate = re.sub(r"^--(?:with|without)-", "ngx_", name)
        if candidate in modules:
            module = candidate
    if option.endswith("=dynamic") or name in {"--add-dynamic-module", "--add-module", "--with-compat", "--modules-path"}:
        category, equivalent = "module packaging", None
    elif name in PLATFORM_FLAGS:
        category, equivalent = "platform build", "Tokio and OS-specific runtime support" if "epoll" in name else None
    elif name in SUBSTITUTE:
        category, equivalent = "dependency selection", SUBSTITUTE[name]
    elif module:
        category, equivalent = "module selection", mappings.get(module, {}).get("notes")
    elif name in LIFECYCLE:
        category, equivalent = "build or deployment", LIFECYCLE[name]
    elif name.endswith("-temp-path"):
        category, equivalent = "storage layout", None
    elif name.startswith(("--with-md5", "--with-sha1", "--with-libatomic", "--with-perl")):
        category, equivalent = "dependency selection", None
    else:
        category, equivalent = "build or deployment", None
    return {
        "kind": "configure", "reference": "oss", "option": option, "source": "auto/options",
        "category": category, "module": module, "cauce_equivalent": equivalent,
        "status": "mapped" if equivalent else "unmapped",
        "assessment": "platform_or_build_scope" if equivalent else "unmapped",
        "migration": "deployment review", "platform": PLATFORM_FLAGS.get(name),
        "semantic_differences": "Build-time option. Runtime compatibility is tracked in module and directive rows.",
        "verified_equivalent": False, "evidence": [], "priority": priority(module or ""),
    }


def coverage(module, directive, mapping, reference):
    notes = mapping.get("notes")
    status = mapping.get("status", "unmapped")
    migrations = ("bounded preview" if reference == "oss" and directive in TRANSLATIONS.get(module, ())
                  else "manual" if notes and status != "mapped_unimplemented" else "unsupported")
    sources = [
        {"scope": FILES[key][0], "path": FILES[key][1]}
        for key, (name, directives) in EVIDENCE.items()
        if module == name and (directive is None or directive in directives.split())
        and (ROOT / FILES[key][1]).is_file()
    ]
    if reference == "nginx-acme" and directive in {"acme_issuer", "acme_certificate", "uri", "challenge", "state_path"}:
        sources.append({"scope": "Cauce HTTP-01 fixture", "path": "bench/program/evidence/milestone-9/qualification/acme-overlap-exact.log"})
    # Existing inventory uses "verified" for subsets. Never elevate the whole
    # registration on that basis.
    if status in {"verified", "implemented"}:
        status = "partial"
    if status == "verified_equivalent":
        kind = "module aggregation" if directive is None else "registration"
        raise ValueError(f"{kind} qualification requires live evidence from the qualification runner")
    if history := mapping.get("historical_evidence"):
        sources.append({"scope": "historical behavior subset", "path": history})
    assessment = {"unsupported": "unmapped", "partial": "partially_implemented"}.get(status, status)
    assert assessment in {"unmapped", "mapped_unimplemented", "partially_implemented",
                          "implemented_unverified", "verified_equivalent", "platform_or_build_scope"}
    return {
        "status": status, "assessment": assessment, "cauce_equivalent": notes,
        "semantic_differences": mapping.get("semantic_differences", notes or "No Cauce behavior mapping established."),
        "migration": migrations, "evidence": sources, "verified_equivalent": status == "verified_equivalent",
        "platform": PLATFORMS.get(module),
        "priority": priority(module, directive or "") if reference == "oss" else "add-on",
    }


def accepted_arity(flags):
    counts = set()
    for flag in flags:
        if match := re.fullmatch(r"NGX_CONF_TAKE([1-7]+)", flag):
            counts.update(int(n) for n in match[1])
    if "NGX_CONF_NOARGS" in flags:
        counts.add(0)
    if "NGX_CONF_FLAG" in flags:
        counts.add(1)
    minimum = next((count for symbol, count in (("ANY", 0), ("1MORE", 1), ("2MORE", 2))
                    if "NGX_CONF_" + symbol in flags), None)
    return {"accepted_counts": sorted(counts), "variadic_minimum": minimum,
            "block": "NGX_CONF_BLOCK" in flags}


def semantic_rows(modules, mappings, reference, provenance, build_options):
    for module, definitions in sorted(modules.items()):
        module_status = coverage(module, None, mappings.get(module, {}), reference)
        yield {
            "kind": "module", "reference": reference, "module": module,
            "sources": [source for source, _, _ in definitions],
            **module_status,
        }
        for source, module_type, directives in definitions:
            for order, (directive, flags) in enumerate(directives):
                known = REVIEWED.get((module, directive), {}) if reference == "oss" else {}
                registration = provenance[(source, module, order)]
                contexts = [flag for flag in flags if flag.endswith("_CONF") or flag == "NGX_DIRECT_CONF"]
                if reference == "nginx-acme":
                    arguments, default, _, _ = ACME_REVIEW[directive]
                    known = {"arguments": [arguments], "default": default,
                             "inheritance": "Explicit issuer block settings and server certificate bindings.",
                             "source_functions": [registration["setter"]]}
                    if registration["within"]:
                        contexts.append(registration["within"])
                task_id = f"{reference}/{source}/{module}/{directive}/{order}"
                yield {
                    "kind": "directive", "reference": reference, "module": module,
                    "directive": directive, "definition_ordinal": order,
                    "source": source, "module_type": module_type,
                    "task_id": task_id,
                    "registration": registration,
                    "accepted_arity": accepted_arity(flags),
                    "arguments": known.get("arguments"),
                    "reference_default": known.get("default"),
                    "reference_inheritance": known.get("inheritance"),
                    "reference_functions": known.get("source_functions", []),
                    "semantic_audit": "reviewed_subset" if known else "pending",
                    "build_options": build_options.get(module, []),
                    "context": contexts,
                    "parser_flags": flags,
                    **coverage(module, directive, mappings.get(f"{module}.{directive}", {}), reference),
                }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tarball", type=Path)
    parser.add_argument("--njs-tarball", type=Path)
    parser.add_argument("--acme-tarball", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = INVENTORY["read_reference"](args.tarball, INVENTORY["URL"])
    provenance = {}
    modules, configure_options = INVENTORY["inventory"](data, provenance)
    mappings = json.loads((OUTPUT.parent / "nginx-coverage.json").read_text())["mappings"]
    options = [configure(option, modules, mappings) for option in configure_options]
    build_options = {}
    for option in options:
        if option["module"] is not None:
            build_options.setdefault(option["module"], []).append(option["option"])
    rows = list(semantic_rows(modules, mappings, "oss", provenance, build_options))
    rows.extend(options)
    for name, path in (("njs", args.njs_tarball), ("nginx-acme", args.acme_tarball)):
        provenance = {}
        addon = INVENTORY["add_on_inventory"](name, path, provenance)
        table = {module: [(item["source"], item["type"],
                           [(row["name"], row["flags"]) for row in item["directives"]])
                          for item in row["definitions"]]
                 for module, row in addon["modules"].items()}
        addon_mappings = {}
        if name == "nginx-acme":
            for module in table:
                addon_mappings[module] = {"status": "partial", "notes":
                    "Cauce manages HTTP-01 issuance and renewal with a shared HTTPS/QUIC resolver. The add-on's configuration and challenge variants require separate verification."}
                addon_mappings.update({f"{module}.{directive}": {"status": status, "notes": notes}
                                       for directive, (_, _, status, notes) in ACME_REVIEW.items()})
        rows.extend(semantic_rows(table, addon_mappings, name, provenance, {}))
    counts = Counter((row["reference"], row["kind"]) for row in rows)
    assert counts == {("oss", "module"): 120, ("oss", "directive"): 754, ("oss", "configure"): 149,
                      ("njs", "module"): 4, ("njs", "directive"): 55,
                      ("nginx-acme", "module"): 1, ("nginx-acme", "directive"): 15}, counts
    rendered = "".join(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n" for row in rows)
    if args.check:
        if rendered != OUTPUT.read_text():
            parser.exit(1, "Compatibility backlog drift\n")
    else:
        OUTPUT.write_text(rendered)
    for key, value in sorted(Counter((r["reference"], r["kind"], r["status"]) for r in rows).items()):
        print(*key, value)
    print("sha256", sha256(rendered.encode()).hexdigest())


if __name__ == "__main__":
    main()
