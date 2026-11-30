# Cauce 1.0 gap analysis

The fixed OSS denominator is NGINX 1.30.8. The source, checksum,
module variants and parser command contexts live in the pinned registry.
The JSONL backlog emits one row per module, directive registration and
configure option pattern. Shared fixtures verify the scope described
by the fixture, while the associated directive and module stay partial
until their full supported semantics have evidence.

The table records static registry classifications. The Milestone 16B dashboard records six qualified registrations and 49 scoped passes on its exact Full executable. The five socket-keepalive registrations cover HTTP Proxy, gRPC, FastCGI, uWSGI and SCGI. The empty GIF module requalified. New scoped contracts cover upstream response visibility and cache revalidation. [Release dashboard](../compatibility/evidence/milestone-16b/release-dashboard.json)

| Reference | Entries | Partial or mapped | Unmapped | Equivalent |
| --- | ---: | ---: | ---: | ---: |
| OSS modules | 120 | 48 partial | 72 | 0 |
| OSS directive registrations | 754 | 202 partial | 552 | 0 |
| OSS configure patterns | 149 | 65 mapped | 84 | Build scope |
| njs modules | 4 | 0 | 4 | 0 |
| njs directives | 55 | 0 | 55 | 0 |
| nginx-acme modules | 1 | 1 partial | 0 | 0 |
| nginx-acme directives | 15 | 10 partial, 5 mapped but unimplemented | 0 | 0 |

Unmapped entries have no established mapping in the current audit.
They remain implementation or semantic review work. Configure options
are tracked as build, packaging, dependency, platform or deployment
choices. Official add-ons are separate.

[Source registry](../compatibility/nginx-oss.yaml)
[Machine-readable backlog](../compatibility/nginx-gap-backlog.jsonl)
[Generator](../scripts/nginx-gap-audit.py).

HTTP core `internal` remains partial. The live comparisons cover
external rejection, inherited guards, rewrite entry and reload.
Controlled comparisons also cover literal error page URI entry, terminal try_files, relative and absolute index reselection, and scoped random index internal entry. SSI, post actions, slice and remaining delegated entry behavior still require implementation or proof. Milestone 13B aligned response-header timing in the optional reference mode and compared truncation after a committed body prefix for FastCGI, SCGI and uWSGI. Native caps, reference duration grammar, buffered backpressure and lifecycle differences leave those read-timeout registrations partial. The semantic graph groups shared dependencies for the next
qualification batches.

Milestone 16B added scoped progressive completion cases. A buffered mid-body
stall can still expose a different committed prefix due to the reference
event pipe's flush thresholds. Header pass policies keep protected fields
under gateway ownership. Cache revalidation retains native cache
eligibility and metadata safety. No new registration reached full
qualification. [Family progress](../compatibility/evidence/milestone-16b/progress.json) [Remaining obligations](../compatibility/evidence/milestone-16b/open-obligations.md)

## Release gates

| Priority | Remaining work | Verified base |
| --- | --- | --- |
| P0 | Add active Stream and mail probes and exercise connection storms and concurrent DNS recovery. | Shared recursive DNS with address rotation in HTTP/1, HTTP/2, TCP, UDP and authenticated POP3 fixtures. Passive Stream TCP and mail circuit breakers with bounded recovery probes, and optional Stream failover before connection. |
| P0 | Qualify long-run disk I/O stability and native disk-cache performance. Evaluate preserving verified entries after an unclean shutdown. | Bounded disk tier, corruption checks, write invalidation, verified clean reconstruction, cold crash recovery and Linux tmpfs ENOSPC recovery. |
| P0 | Qualify public ACME interoperability and long-run provider recovery. | Local Pebble HTTP-01 and DNS-01 wildcard issuance, lease cleanup after an ambiguous provider failure, and renewal during HTTPS and QUIC traffic. |
| P0 | Complete reference authorization assignment and inheritance, and more interaction proofs for `satisfy`. | Ordered address and method policies, Basic verification, authorization subrequests and native `satisfy` composition. |
| P1 | Expand Stream and mail reload fault injection and sustained traffic qualification. | Retained Stream and mail sockets, certificate rotation, bind rollback and protocol-aware draining. |
| P1 | Complete inheritance across contexts, PCRE-only behavior, maps, variables, buffering, temporary files, subrequests, conditional filters and remaining web modules. | Scoped nested location precedence, literal response additions, upstream SNI control, named jumps and selected compiled policies. |
| P1 | Expand migration to application, caching and mail deployments with complete unsupported behavior accounting. | Bounded include expansion, literal nested routing, source mappings, variable diagnostics, selected policy inheritance and an optional generated-YAML check. |
| P1 | Qualify disabled-module cost and native capacity for each distribution. | Cargo composition, explicit capability rejection and build staging. |
| Independent | Evaluate sandboxed JavaScript for njs semantics, and a separate WASM extension interface with explicit capabilities and resource budgets. | Separate njs accounting. |
| Release | Qualify native Linux ARM64, current AMD64 and multicore performance, including all benchmark families. | Historical baseline and local functional evidence. |

[Native performance](PERFORMANCE-NATIVE.md)
[Remediated SQLite advisory](SQLITE-SECURITY.md)
[Milestone 10 evidence](PERFORMANCE-MILESTONE-10.md)
[Milestone 9 evidence](PERFORMANCE-MILESTONE-9.md).

## Milestone 12 update

The parser/default/inheritance review has 180 OSS entries. Four registration suites passed scoped comparisons against exact artifacts. None closes its full contract. Internal redirect and subrequest entry, later expression phases, full upstream policies and native competitive measurements remain open. [Milestone 12 evidence](MILESTONE-12-SEMANTIC-COMPILER.md).
