# NGINX OSS functional parity

[Cauce's compatibility registry](../compatibility/nginx-oss.yaml) records
the pinned NGINX release, module variants, directive registrations,
configure options and observable behaviors. Official add-ons are
listed separately. A directive stays partial until its documented
semantics are covered.

## Milestone 16B upstream contracts

The controlled release passed 394 requests and 88 configuration rejections across 55 registration contracts. The five independent module interaction suites passed 19 further requests. Six registrations and the empty GIF module retained full qualification. Ten scoped visibility contracts cover inherited hide and pass lists, case-insensitive names and exact repeated-field order on five adapters. Four scoped cache contracts cover expired-entry validator selection, unconditional replacement, renewal and filtered cache hits. [Release dashboard](../compatibility/evidence/milestone-16b/release-dashboard.json) [Wire observations](../compatibility/evidence/milestone-16b/qualification-bundle.json)

The application read-timeout contracts retain their streaming and progressive scopes. On a mid-body buffered stall the two runtimes can deliver different byte counts before truncation. Protected upstream fields, exact event-pipe behavior, cache admission differences and remaining lifecycle obligations stay open. [Contracts](../compatibility/verification-manifests.json) [Rejected runs](../compatibility/evidence/milestone-16b/rejected-runs.json)

## Milestone 16A.2 filter and authorization contracts

The controlled Full build requalified `empty_gif` and the five upstream socket-keepalive registrations. The full empty GIF module remains qualified. Access, authorization subrequests, header filters, and streaming substitution each passed a separate scoped interaction contract. The fixed inventory has 35 scoped registration passes and six full registrations. [Release dashboard](../compatibility/evidence/milestone-16a2/release-dashboard.json)

New runtime evidence covers bounded child assignment expressions, HTTP/1.1 and HTTP/2 trailer comparison, selected expiration behavior, substitution across chunks, and bounded SSI commands. HTTP/3 trailer delivery and composed cache isolation also have independent Cauce interoperability fixtures. Open obligations distinguish reference behavior from the native privacy and resource policy. [Controlled proof bundle](../compatibility/evidence/milestone-16a2/qualification-bundle.json) [Contracts](../compatibility/verification-manifests.json)

## Milestone 16A module qualification

One controlled Full build and one extended NGINX OSS 1.30.8 build ran 25 registration contracts. The first fully qualified module, `ngx_http_empty_gif_module`, matched its fixed GIF bytes and metadata, conditional and range behavior, method handling and configuration rejection. Its separate seven-request interaction contract covered nested locations, authorization, error-page delivery and reload. The five upstream socket-keepalive registrations also qualified. [Dashboard](../compatibility/evidence/milestone-16a/release-dashboard.json) [Raw comparison bundle](../compatibility/evidence/milestone-16a/qualification-bundle.json)

Six new scoped contracts cover index, random index and the four autoindex registrations. The three addition contracts also cover field inheritance and resets. Their remaining deployment and representation interactions are recorded per registration. [Contracts](../compatibility/verification-manifests.json)

## Milestone 13B upstream qualification

The Full runtime at `51cbc17b11ade56e6da866bf2689e237dde6c4a7` fully qualified the FastCGI and SCGI TCP socket keepalive registrations in controlled live comparisons with the pinned reference. The fixtures exercised TCP flags, Unix sockets, defaults, inheritance, rejection, reload and FastCGI connection reuse. Cauce materializes the reference default of off in effective YAML for these comparisons. Native Cauce defaults retain their existing TCP keepalive timers. [Live dashboard](../compatibility/evidence/milestone-13b/release-dashboard.json) [Portable observations](../compatibility/evidence/milestone-13b/qualification-bundle.json)

Ten further registrations passed within scope. HTTP Proxy and gRPC socket keepalive retain TLS and pooling obligations. uWSGI retains a secure transport obligation. The application read-timeout contracts have an opt-in reference header timer and body timer coalescing, with wider reference duration grammar, buffered backpressure and lifecycle interactions still open. The fixed inventory covers 754 registrations and is maintained independently of release qualification. [Open obligations](../compatibility/verification-manifests.json)

## Milestone 13 upstream batch

The fixed inventory still contains 754 OSS registrations. Milestone 13 adds 15 partial mappings, bringing the total to 156 partial, 1 mapped but unimplemented and 597 unmapped. Seven registration contracts passed controlled live comparisons in their declared scope. Each still has open obligations, so current-release qualification remains zero. The extended Darwin and Linux references each completed all 907 scalar parser probes. [Registration manifests](../compatibility/verification-manifests.json) [Upstream policy evidence](UPSTREAM-POLICY-ENGINE.md)

## Milestone 3 routing slice

Cauce selects a virtual host by exact authority, longest leading wildcard
and longest trailing wildcard. Within that virtual host, a literal
exact location takes priority over the longest segment-aware prefix.
A missing location returns 404 for the selected host. Reload compiles
and validates the complete candidate before publishing it.
[Configuration and YAML example](CONFIGURATION.md#virtual-hosts-and-locations)
[Routing decision](adr/0009-virtual-host-and-location-precedence.md).

The Linux ARM64 real-socket comparison with NGINX OSS 1.30.8 matched all
11 shared cases. They include uppercase hostnames, multiple wildcard labels,
overlapping wildcard classes, exact-host priority, exact path and query
handling, and an explicit 404 default on the NGINX fixture. Cauce's
authority port remains significant. URI normalization, implicit defaults,
regular expressions, modifiers other than `=`, named locations and
internal redirects still have distinct or missing semantics.
[Differential fixture](../tests/compare_nginx_routing.py)
[Observed responses](../bench/program/evidence/milestone-3/routing-nginx.jsonl).

The offline migration preview translates the covered common names and
literal locations of one IPv4 HTTP server. It includes a confidence
classification and a validation command. Unsupported structures cause
the preview to fail before writing a candidate. YAML and TOML both support
binary byte units, parsed once during configuration preparation. Validation
and atomic reload operate on normalized byte counts.
[Migration usage](CONFIGURATION.md#nginx-migration-report).

## Remaining priority order

| Area | Next verified slices |
| --- | --- |
| Reverse proxy | Default hosts and listener boundaries, redirects and rewrites, header policies, trusted client addresses, buffering, balancing and dynamic upstream lifecycle. |
| TLS | SNI, mutual TLS, certificate policy and renewal with staged rotation. |
| Web serving | Safe static roots, request conditions and ranges, caching and compression. |
| Network gateway | TCP and UDP admission, passthrough, PROXY protocol and connection draining. |
| Additional protocols | HTTP/3, FastCGI, uWSGI, SCGI, mail and remaining modules. |

[Adoption backlog](NGINX-COMPATIBILITY-BACKLOG.md).

## Milestone 4 gateway slice

The flat location table now supports exact, literal prefix, `^~`, `~`
and `~*` precedence on validated raw paths. Regex declarations retain
their configuration order. The migration preview translates flat
literal locations and reports regex and named locations for manual
review. [Advanced YAML example](../examples/advanced-locations.yaml).

Route-local header policies set or remove request and response fields
after hop filtering. Cauce protects forwarding, framing, tracing and
protocol-owned headers. The migration preview translates fixed
`proxy_set_header` values and `proxy_hide_header` on flat locations.
The pinned NGINX differential passed 19 routing cases and one
request/response header policy case over real Linux sockets.
[Header policy YAML](../examples/header-policies.yaml)
[Differential evidence](../bench/program/evidence/milestone-4/nginx-differential.jsonl).

| Registry scope | Verified | Implemented | Partial | Unsupported or unmapped |
| --- | ---: | ---: | ---: | ---: |
| NGINX OSS module definitions | 0 | 0 | 8 | 112 |
| Directive registrations across compiled and conditional variants | 0 | 0 | 26 | 728 |
| Recorded observable behaviors | 6 | 0 | 8 | 19 |
| Configure option patterns | 0 | 0 | 0 | 149 |
| Official add-on directive registrations | 0 | 0 | 0 | 70 |

The official add-on inventory is njs 1.0.2 with 55 registrations and
nginx-acme 0.4.2 with 15. The registry counts registrations independently
of directive names. Its six verified behaviors do not confer full
coverage on any module or directive.
[Machine-readable coverage counts](../bench/program/evidence/milestone-4/coverage-counts.json).

## Milestone 5 production gateway

NGINX OSS 1.30.8 and Cauce exchanged real requests for the shared trusted
client, route action, access, admission and weighted balancing fixtures.
The same suite exercised both compact and sharded pooling. The Cauce-only
security and lifecycle cases cover consistent placement, reload with an
in-flight HTTP/2 stream and physical per-peer socket admission.
[Socket fixture](../tests/compare_nginx_gateway.py)
[Compact results](../bench/program/evidence/milestone-5/gateway-compact.jsonl)
[Sharded results](../bench/program/evidence/milestone-5/gateway-sharded.jsonl).

| Inventory scope | Verified | Implemented | Partial | Unsupported or unmapped |
| --- | ---: | ---: | ---: | ---: |
| NGINX OSS module definitions | 0 | 0 | 13 | 107 |
| Directive registrations | 0 | 0 | 51 | 703 |
| Recorded observable behaviors | 10 | 0 | 12 | 15 |
| Configure option patterns | 0 | 0 | 0 | 149 |
| njs 1.0.2 registrations | 0 | 0 | 0 | 55 |
| nginx-acme 0.4.2 registrations | 0 | 0 | 0 | 15 |

These totals keep full-module and full-directive coverage separate from the
behaviors observed in shared fixtures. Cauce's rewrite syntax supports
bounded Rust regular expressions and numbered captures. NGINX-specific
PCRE constructs, nested location precedence and complex rewrite scripts
still require manual review. Weight proportions were compared in the
socket fixture. IP and consistent-hash placement, connection-limit
semantics and broader `limit_req` behavior remain partial. The
migration preview supports literal server-level real-IP settings and
origin-relative static returns within its existing configuration subset.
[Machine-readable coverage](../bench/program/evidence/milestone-5/compatibility.json)
[Scope and evidence registry](../compatibility/nginx-oss.yaml)
[Production YAML](../examples/production-gateway.yaml).

The gateway also supports exact SNI certificate selection, mandatory
listener-wide mTLS, upstream client certificates, TLS 1.2/1.3 policies
and session resumption controls. The single-server migration preview
maps literal certificate paths, protocol selections, and mandatory
client verification. Active HTTP/2 and standard gRPC readiness probes
are Cauce extensions. The compatibility totals include partial TLS
directive mappings. They do not count active upstream probes as an
NGINX OSS capability. Per-SNI trust, optional client authentication,
DNS-based endpoint retirement, retry budgets and ACME remain open.
[TLS configuration](CONFIGURATION.md#tls-certificates-and-mutual-authentication)
[Active health configuration](CONFIGURATION.md#active-upstream-health).

## Milestone 6 content delivery

The pinned NGINX 1.30.8 socket fixture verifies shared static GET, HEAD,
root, alias, index, literal try_files and direct-response behaviors.
Conditional requests and bounded single, suffix, multipart and date
If-Range responses also match in the tested subset. Gzip comparisons
check decoded content and negotiated headers. Cauce uses weak static
validators and a different directory-listing format. Brotli is available
through Cauce's own configuration.
[Socket fixture](../tests/compare_nginx_content.py)
[Raw outcomes](../bench/program/evidence/milestone-6/nginx-content.jsonl).

Memory proxy caching remains partial relative to proxy_cache. Its
verified local behavior includes public-response caching, bounded
collapse, freshness, revalidation, stale serving and invalidation.
NGINX disk storage and the Cauce memory policy have distinct resource
and lifecycle contracts. [Machine-readable coverage](../bench/program/evidence/milestone-6/compatibility.json).

The pinned inventory records 23 partial modules out of 120 and
71 partial directive registrations out of 754. It has 12 verified
observable behaviors. The 149 configure option patterns remain
inventoried separately. The njs and nginx-acme inventories remain
separate from the core counts.

## Milestone 7 multiprotocol gateway

The pinned inventory contains 120 modules, 754 directive registrations,
149 configure option patterns and 70 separately scoped add-on directive
registrations. The new differential cases cover TCP half-close and
weight distribution, UDP echo boundaries, TLS ClientHello SNI and
default routing, trusted PROXY v1 source and payload propagation, and
an HTTP/3 response over QUIC. [Layer 4 tests](../tests/stream/interop.py)
[HTTP/3 tests](../tests/http3/interop.py).

Cauce also verifies its own IPv6 and Unix transport, ALPN-based preread,
PROXY v2 framing and policies, UDP limits and cancellation. NGINX's
Stream SSL termination, resolver semantics, dynamic upstream areas,
and remaining HTTP/3 behavior need separate implementation and
differential evidence. [Registry](../compatibility/nginx-oss.yaml).

## Milestone 8 application and mail scope

The pinned registry contains 120 OSS modules and 754 directive
registrations. Of these, 39 modules and 116 registrations have partial
mappings. The default unsupported status applies to 81 modules and
638 registrations. The behavioral ledger records 23 verified cases,
22 partial cases and four unsupported cases. It also inventories 149
configure option patterns and five official add-on modules with
70 directive registrations. [Counts](../bench/program/evidence/milestone-8/coverage-counts.json).

The application comparisons cover seven PHP-FPM cases and five each
for native uWSGI and SCGI. The mail comparison covers SMTP submission
with Postfix and IMAP and POP3 login with Dovecot. Script expressions
and inherited gateway configuration require manual migration. Mail
credential rewriting, challenge mechanisms outside the documented
password-based subset, and acceptance of unauthenticated SMTP remain
outside the implemented scope. Shared TTL-aware DNS, advanced resilience,
background cache revalidation, disk cache, ACME and Stream TLS remain
open. [Registry](../compatibility/nginx-oss.yaml) [Interoperability](PERFORMANCE-MILESTONE-8.md).

## Milestone 9 infrastructure slices

Stream TLS shared cases cover default and named certificates, downstream
mTLS, verified upstream TLS and backend hostname rejection against NGINX
OSS 1.30.8. DNS rotation, upstream circuits, detached cache refresh,
disk storage and local ACME have independent Cauce fixtures. These
capabilities also have configuration and lifecycle differences that
remain in the source-derived backlog.

[Gap analysis](CAUCE-1.0-GAP-ANALYSIS.md)
[Milestone 9 evidence](PERFORMANCE-MILESTONE-9.md).

The pinned Alpine Linux ARM64 reference passed 20 routing cases, 11
gateway cases per pool layout and 15 content cases. The Stream TLS
fixture checks SNI selection, mutual authentication and verified backend
hostnames. The registry retains partial status for the corresponding
directive registrations. [Pinned differential evidence](../bench/program/evidence/milestone-9/linux-nginx/).

## Milestone 10 compatibility batches

The new fixtures establish nested location precedence for the shared raw URI
subset, literal response header additions with repeated values and status
rules, and explicit upstream SNI toggles with verification intact. The
migration preview expands literal child locations with explicit handlers and
tracks their output route IDs. IPv4 access cases match the restricted
allowlist subset, including inheritance and replacement. The audit adds
three partial registrations and records two security-related implementation
gaps for method-scoped policies and access-handler composition.
The fixed denominator and exact-equivalence count remain unchanged.
[Coverage and observed differences](PERFORMANCE-MILESTONE-10.md).

## Milestone 11 registration proof

Milestone 11 recorded HTTP core `internal` as verified equivalent. Milestone 12 reclassified it as partial after auditing the other internal entry mechanisms.
Its manifest requires independent execution of argument, context,
default, inheritance, rewrite and reload cases. The parent module
remains partial. The registry keeps directive, module, configure and
add-on assessments separate.
[Proof and scope](PERFORMANCE-MILESTONE-11.md).

## Milestone 12 directive proof

The exact-runtime comparisons passed for the covered behavior of `internal`, `default_type`, `add_header_inherit` and `map`. Each reviewed contract retains its remaining obligations. The reviewed inventory now includes 180 parser or semantic subsets. [Milestone 12 evidence and counts](MILESTONE-12-SEMANTIC-COMPILER.md).

## Milestone 14 execution contracts

The retained Full runtime recorded 2 fully qualified registrations and 16 scoped passes. The new scoped contracts cover error pages, recursive error pages, authorization subrequests and the addition filter registrations. The internal fixture retains all prior cases and adds URI error-page, terminal try_files and relative index entry. HTTP Proxy keepalive adds HTTP/1.1 TLS socket and reuse observations. HTTP/2 reuse remains open. [Controlled release dashboard](../compatibility/evidence/milestone-14/release-dashboard.json)
