# Upstream policy engine

Milestone 13 compiles upstream limits at the existing HTTP, server and location boundaries. The request handler selects a compiled policy from the active generation. HTTP/1.1, HTTP/2 and application gateway leases keep their existing wire adapters. FastCGI, uWSGI and SCGI share socket progress timers and body capture while retaining their own framing.

## Deadlines

| Setting under `http_policy.upstream` | Measurement |
| --- | --- |
| `acquire_ms` | Elapsed pool acquisition, including admission and connection availability |
| `dns_ms` | Elapsed DNS work, including bounded refresh when explicitly configured |
| `connect_ms` | Elapsed TCP or Unix socket connection |
| `tls_handshake_ms` | Elapsed upstream TLS handshake |
| `response_headers_ms` | Absolute deadline for a complete upstream response head |
| `read_idle_ms` | Socket-read progress on opted-in application adapters, body-frame progress on HTTP adapters |
| `write_idle_ms` | Socket-write progress on opted-in application adapters, upload-body progress on HTTP adapters |
| `request_ms` | Absolute request budget. Earlier transport limits and the inbound gRPC deadline still apply. |

A declaration replaces the inherited value for that field. Unset settings inherit the nearest declaration or use process limits. Route values may tighten the process caps. Downstream write timing remains governed by the existing downstream stream and request deadlines. HTTP/1.1 and HTTP/2 head parsing still use the absolute header budget. The current HTTP upload timer does not measure socket-write inactivity.

## Buffering and replay

`request_buffer` and `response_buffer` accept `mode: streaming` or `mode: buffered` with `max_bytes` and `memory_threshold`. Streaming is the native default. A location can explicitly restore streaming after an inherited buffered declaration.

```yaml
proxy:
  upstream_storage:
    directory: /srv/cauce/spool
    memory_bytes: 64MiB
    disk_bytes: 256MiB
  http_policy:
    upstream:
      response_headers_ms: 3s
      read_idle_ms: 2s
      request_buffer:
        mode: buffered
        max_bytes: 16MiB
        memory_threshold: 256KiB
```

The process reserves buffer capacity before retaining data. Before a spill, it reserves the disk upper bound. Disk files are anonymous and owned by the replay body or in-flight filesystem work. The filesystem work runs on blocking workers, while each replay reader uses bounded chunks and an independent offset. Cancellation releases retained capacity once any in-flight file operation completes. A storage root or quota change requires a restart. Operators should provision the spool on a filesystem with enough capacity for the configured quota.

Request capture validates lengths before upstream transmission. This lets a buffered unknown-length body use SCGI and uWSGI length fields. Legacy application-route buffering cannot be combined with shared request buffering on the same route. Capture fails closed on overflow, invalid framing or trailers. The streaming path preserves its existing trailer behavior.

An opted-in ordinary response is validated and captured before downstream commitment. Oversize and truncated responses produce 502, elapsed capture deadlines produce 504, and storage capacity or I/O failures produce 503. SSE, gRPC and WebSocket upgrades continue on streaming paths. Full-response capture is incompatible with cache or compression on the same route. This policy covers finite response capture. NGINX buffering can begin downstream delivery while the upstream is still producing data.

Cauce attempts one budgeted alternate endpoint when connection acquisition fails before transmission. The method must be GET, HEAD or OPTIONS, the body must be empty or retained, and time must remain. A response status, partially transmitted body or downstream commitment cannot trigger replay through this path.

## Header expressions

`headers.request_set_expression` replaces fields before the upstream exchange. Empty expansions remove the target field. It shares route expression budgets, rejects protected protocol headers and conflicts with existing edits, and requires an uncached upstream route. Response additions can read `$status`, `$upstream_status` and `$upstream_addr`. The upstream address comes from the selected socket destination, with the Unix endpoint retained for Unix sockets. Local, redirect and cached responses evaluate without a live upstream exchange. Request expressions retain both the original target and the current URI after navigation.

Phase checks reject response-only variables in request consumers. Both directions enforce printable ASCII and byte limits on expansions. Cache captures precede response additions. Streaming upgrades retain their dedicated handshake paths. Response filters on every gateway-generated error remain open.

## Response visibility and cache renewal

`http_policy.upstream_response_headers` accepts `defaults: native` or
`defaults: nginx_1_30_8`, plus independent `hide` and `pass` lists. An
unset list inherits from HTTP, server or the nearest location. A
declaration replaces only that list. A pass entry restores each
matching occurrence in its original order. The pinned default mode
suppresses origin Date and Server for HTTP Proxy and gRPC, and also
suppresses X-Pad for HTTP Proxy. CGI status parsing and trusted X-Accel
control handling retain their protocol rules.

Visibility applies to the response head after caching and authorization
inspect the origin fields. Authorization assignments can distinguish
sanitized upstream fields from fields sent by the child. Cache hits use
the current route's policy. Cache routes reject hide lists that would
remove cache-control or representation metadata. Forwarded HTTP and
gRPC trailers use the same hide and pass lists after trailer size and
protocol validation. Informational responses remain open.

```yaml
http_policy:
  upstream_response_headers:
    defaults: nginx_1_30_8
    hide: [X-Origin-Debug]
    pass: [Date]
  upstream:
    cache_revalidate: true
```

`http_policy.upstream.cache_revalidate` inherits independently of other
upstream settings. Set it to true to send any stored ETag and
Last-Modified validators together on an expired-entry fetch. Set it
to false for an unconditional origin fetch. Unset keeps native
ETag-first selection. Foreground and background fetches use the same
selection. Public-cache eligibility, 304 metadata validation and the
origin representation remain subject to the existing cache guards.

`http_policy.upstream.application_header_bytes` caps the decoded response
head for FastCGI, uWSGI and SCGI within the process header limit. The
gateway retains body bytes beyond the header for progressive delivery.

`http_policy.upstream.response_buffer.segment_bytes` sets the progressive
pipe's memory segment in whole KiB from 1 to 16 KiB. The default is
16 KiB. `disk_write_bytes` can batch segments from a single received frame
into one positional write, up to 16 KiB and the disk quota. The default
write size is one segment. The memory window fits 1 to 64
whole segments and is reserved against the process quota. CGI reference
timing re-arms the read-idle timer after downstream capacity or spool
work pauses origin reads. The absolute request deadline continues to run.

## Compatibility evidence

The registration fixtures share an independent protocol origin. For FastCGI, SCGI and uWSGI they assert a successful split response, a 504 stall with an inherited budget, a successful location override and rejection of an invalid duration. A separate exploratory run with more frequent header fragments crossing the inherited idle interval returned a Cauce success and an NGINX 504. The pinned NGINX event timer coalesces nearby updates. A separate real-socket matrix verified that an origin did not receive a prefix before the complete upload in buffered mode and received it while the client still withheld the suffix in streaming mode. This matched for HTTP/1.1, FastCGI, uWSGI and SCGI with explicit known-length settings. The timeout registrations retain open obligations for parser bounds, defaults, body stalls, retries, reuse and cancellation. [Registration contracts](../compatibility/verification-manifests.json)

The migration preview can emit explicit streaming for literal location-level HTTP proxy buffering set to off. It translates supported positive connect timeouts within the preview process cap. Buffered migration needs an explicit memory and disk quota decision. [Configuration schema](../schemas/cauce.schema.json) [Source-derived family inventory](../compatibility/upstream-policy-families.json)

Terminal `error_page`, terminal `try_files` navigation and trusted upstream `X-Accel-Redirect` remain open. Existing typed rewrites and named locations continue to enforce the shared transition budget. The `internal` registration remains partial.

## Milestone 13B

Application routes can select `http_policy.upstream.read_idle_mode: nginx_1_30_8`. The unset compatibility timeout is 60 seconds and must fit the process cap. The upload-completion event starts the compatibility response-head timer. The pinned reference does not rearm that timer for partial headers because the renewal in `ngx_http_upstream_process_header` is disabled. The separate body event path uses the 300 ms coalescing rule in `ngx_event_timer.h`. Cauce keeps its absolute request and response-head limits and its native quantity grammar. The reference accepts zero and a wider duration grammar. Buffered backpressure, retries and secure uWSGI still need read-timeout evidence.

Clear HTTP/1.1 TCP and Unix routes can select `http1_wire_idle: true` with explicit read or write idle durations. This mode watches pending OS reads and writes, including partial messages and vectored writes. These exchanges use dedicated upstream sockets. Existing connection reuse stays available to native routes. HTTP/2 shared connection activity does not count as another stream's progress. TLS socket instrumentation and HTTP/2 stream-level wire deadlines remain open.

`response_buffer.mode: buffered` still captures the entire finite entity before commitment. The `progressive` mode uses an independent producer, a bounded queue, and a reusable request-local window of 16 KiB segments. `memory_bytes` sets that window, and `disk_bytes` caps an optional anonymous file. The writer and reader use separate positional offsets. An exhausted spill reservation applies backpressure. Malformed or failed bodies after commitment terminate the transfer. SSE, WebSocket and gRPC retain their streaming paths. Response cache and compression remain separate policies. The NGINX event-pipe buffer-size directives still need individual qualification.

Both buffering modes share a process cap of 32 blocking file operations, 128 spool files and 128 transient 16 KiB read pages. Byte, descriptor, and operation charges stay with the underlying file task if its waiter is cancelled. Memory and transient read charges stay with delivered bytes until the transport releases them.

The release passed separate disk-cache and request-spool ENOSPC fixtures on Linux tmpfs. A socket test observed a progressive file grow while a client withheld reads, verified that the directory held no named spool, then observed the descriptor close after client cancellation and successfully issued a subsequent request. A controlled blocking-worker test verifies that capacity remains charged until a stalled job returns. [Validation receipts](../compatibility/evidence/milestone-13b/validation.json)

After a successful finite capture, an exclusive upstream lease can retire early if the full upload and framing have completed and the transport can be returned or closed safely. Downstream request admission and accounting continue for the retained body. Multiplexed streams and progressive bodies retain their existing lease ownership.

`http_policy.upstream.socket_keepalive` accepts `on`, `off`, and `native`. Explicit flags apply to new TCP sockets, and reusing a connection preserves its original setting. The HTTP migration preview materializes the reference default of off and preserves overrides. Existing Cauce files retain the native keepalive timer configuration.

`headers.response_pass` cancels selected explicit response hide rules and preserves the order of repeated fields. Protected fields remain subject to protocol and security policy. Response additions gated out by status skip expression evaluation. Broader reference header defaults, dynamic input header variables and post-transmission retries remain open.

## Milestone 14 keepalive observations

The controlled HTTP Proxy contract includes fresh TLS on and off and a reused HTTP/1.1 TLS connection retaining its original socket option after a route-level override. Pinned NGINX also applies the registration to HTTP/2. Independent HTTP/2 and gRPC TLS probes agreed on fresh sockets while the tested reference opened fresh sockets where Cauce reused them. Those registrations retain an open reuse obligation. Secure uWSGI and the remaining application timeout and retry obligations stay open. [Release dashboard](../compatibility/evidence/milestone-14/release-dashboard.json)


## Milestone 15 socket keepalive family

The five HTTP upstream socket-keepalive registrations passed controlled
verification on the same Full runtime. Cleartext and TLS HTTP/2 tests
observe kernel flags and stream IDs on fresh and reused connections.
gRPC tests also assert the wire trailers. Secure uWSGI supports verified
TLS over TCP and Unix with a handshake deadline. The fixture exercises
client certificates, both TCP flag values, Unix transport and hostname
rejection. Cauce requires upstream certificate verification.
[H2 lifecycle](HTTP2-UPSTREAM-LIFECYCLE.md) [Controlled dashboard](../compatibility/evidence/milestone-15/release-dashboard.json)
