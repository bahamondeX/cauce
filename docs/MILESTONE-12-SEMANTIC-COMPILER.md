# Milestone 12 semantic compiler

The milestone started at `2d4de14554f4d60e6a0d58129bc48ddff7795e13`. The release inputs and the live registration comparisons use runtime commit `8fa28c7c80202031e07a1adb55b8d665d4543f27`.

| OSS directive registrations | Baseline | Milestone 12 | Change |
| --- | ---: | ---: | ---: |
| Inventory | 754 | 754 | 0 |
| Parser or semantic subset reviewed | 11 | 180 | +169 |
| Mapped | 140 | 142 | +2 |
| Partial | 137 | 141 | +4 |
| Mapped but unimplemented | 2 | 1 | −1 |
| Unmapped | 614 | 612 | −2 |
| Verified equivalent in the registry | 1 | 0 | −1 |
| Qualified for the released runtime | 0 | 0 | 0 |
| Registration proof manifests | 1 | 4 | +3 |

The reviewed total includes 170 source-derived scalar contracts and ten existing reviews outside that batch. The scalar batch covers 90 booleans, 41 durations, 21 integers, 12 strings and six byte sizes. Each contract identifies the parser, configuration fields, applicable contexts, literal merge rule and parameterized parser cases. The pinned reference build confirmed 730 of 907 parser cases across 135 registrations. The other 177 cases targeted modules unavailable in that build. The parser results leave end-to-end equivalence open. [Contracts](../compatibility/reviewed-scalar-contracts.jsonl), [templates](../compatibility/contract-templates.json), [registry](../compatibility/nginx-gap-backlog.jsonl).

## Checkpoints

| Commit | Change | Retained evidence |
| --- | --- | --- |
| `461a309` | Controlled artifact construction and live proof validation | Five focused checks for stale inputs, binary substitution, exact case identities and module aggregation |
| `3b4da8c` | HTTP, server and location policy compiler | Six scoped request comparisons, two rejections and SIGHUP rollback |
| `ff0bc88` | Numeric expressions and indexed hostname maps | Six map requests and one redirect after a rewrite |
| `107a7f1` | Source-derived semantic review | 170 scalar parser and literal merge contracts across 17 HTTP modules |
| `5f91dc4` | Explicit bounded PCRE2, regex names and capture consumers | Eight reference comparisons and real-socket fail-closed tests |
| `eee22a7` | Typed navigation and server rewrite phase | Three reference comparisons for server ordering, internal guards and nonmatches |
| `812eb0c` | Ordered access and shared upstream deadlines | Eight ordered-access comparisons, one rejection and deadline behavior over HTTP/1.1 and SCGI |
| `8fa28c7` | Release identities and directive closure evidence | Four live registration suites covering 23 requests and eight rejections |

The first checkpoint moved `internal` from equivalent to partial. The original requests and rejections still passed in the controlled run. The final classification batch added partial entries for `map` and `default_type` and moved `limit_except` from mapped but unimplemented to partial. `add_header_inherit` and `internal` gained evidence while retaining partial status. The four tested registrations have open obligations in their contracts. [Proof contracts](../compatibility/verification-manifests.json), [proof model](COMPATIBILITY-PROOF-INTEGRITY.md).

## Evidence locations

The controlled build at `work/milestone-12/proof-final/qualify-6oxb1615/` records the Cauce and NGINX artifact manifests, executed configurations, raw observations and status. Cauce's Darwin ARM64 Full executable SHA-256 begins `7ac7f721caff`. The NGINX 1.30.8 build SHA-256 begins `74c98b97c0a5`. The exact identities are in `report.json`.

The two dashboards, differential JSON, regression logs, sanitizer result and release checksums are under `work/milestone-12/`. Build output stays in ignored repository-local directories. [Architecture decisions](SEMANTIC-ARCHITECTURE.md), [performance scope](PERFORMANCE-MILESTONE-12.md).

## Release and regression

All six configuration profiles passed. The strict Rust checks passed 70 gateway and 14 collector tests. The two pool strategies each passed 24 real-socket integration tests and the exact Linux ARM64 release passed 59 module-level request comparisons and 11 rejections per strategy. The dedicated routing and gateway suites passed on Linux ARM64. The earlier Darwin routing failure reflected NGINX's compiled caseless-filesystem behavior, and the Darwin gateway run could not bind the fixture's secondary loopback address.

TLS and mTLS, HTTP/2 and gRPC, HTTP/3, WebSocket and SSE, static serving, cache, application gateways, TCP, UDP, mail, migration and collector recovery ran in the regression suite. The optional real PHP-FPM, WSGI and mail origin fixtures also passed. The dedicated disk-cache ENOSPC case was skipped. The PCRE2 ASan and UBSan input driver completed 100,000 inputs, including 2,086 resource-limit outcomes. The RustSec scan found no advisories in the locked dependency set, and the CycloneDX SBOM includes PCRE2.

The Linux Full and Core executables and OCI layouts passed their digests and runtime probes. Both ARM64 images ran in the local ARM64 Linux VM. Both AMD64 images passed under emulation. The probes checked unprivileged execution, HTTPS, PCRE2 captures, readiness, clean SIGTERM and SQLite 3.54.1. The exact build, layer and config identities are in `work/milestone-12/oci/identities.json`.

## Open gates

Complete terminal internal redirects, subrequest entry, broader response filtering and authentication composition. Extend the expression consumers through upstream and response phases. Resolve the remaining directive obligations before a full equivalence claim. The NGINX map hash tuning directives remain unmapped. Run matched native performance campaigns on the staged runtime. Cauce 1.0 qualification remains open.
