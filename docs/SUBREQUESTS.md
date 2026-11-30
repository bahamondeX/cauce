# Bounded HTTP subrequests

An authorization check, mirror target, or body inclusion starts a child dispatch in the parent's immutable generation. The child uses the same authority and resolved client identity and shares the parent's admitted request and connection permits. Its correlation identifier appends a child sequence to the parent's identifier. Child entry is authorized by execution state and is unavailable through an incoming control header.

The parent starts at most eight children across the request tree, with at most three child levels. The process admits up to 64 concurrent children, capped by the configured request capacity. Child admission uses a distinct gate, so a parent holding the only main-request slot can authorize through a child. The child's deadline is the lesser of one second from child startup and the parent deadline. Cancelling an awaited child future aborts its dispatch and releases its leases.

An inclusion can capture up to 64 KiB and shares a cumulative 128 KiB limit with siblings. Child capture keeps data in memory and consumes no spill files. Authorization and mirror jobs discard response bodies. A mirror may outlive completion of the main response within the original deadline. A tracked registry retains up to sixteen active background jobs and cancels them on shutdown.

```yaml
http_policy:
  mirror:
    targets: [/shadow]
    forward_headers: [content-type]
    request_body_max_bytes: 32768
  addition:
    before: /fragments/header
    after: /fragments/footer
    types: [text/html]
```

The default mirror has no body. With an explicit body limit, a known-length upload can be shared with the main exchange under the process memory quota. An oversized or unknown-length body bypasses the mirror. Skipped mirrors and mirror responses do not replace the primary response. Authorization and Cookie propagation require explicit selection. The engine does not use a new downstream client connection. An upstream selected by the child still uses the normal transport and pool.

[HTTP execution](HTTP-EXECUTION-ENGINE.md)
