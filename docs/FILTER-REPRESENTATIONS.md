# HTTP filter representations

The generation compiler resolves header, trailer, expiry, substitution and SSI settings before publication. Header and trailer lists have separate on, off and merge controls. In merge mode local fields precede inherited fields. Trailer declarations use ordinary status gating, skip empty values, and accept printable ASCII custom fields. HTTP/1.1 delivery requires `TE: trailers`. A response with configured trailers keeps its body stream open through the trailing fields on HTTP/1.1, HTTP/2 and HTTP/3.

`http_policy.expires` accepts `off`, `epoch`, `max`, signed time offsets and `modified` offsets. It preserves origin privacy directives and skips responses with cookies. Dynamic and daily time forms remain open.

## Origin cache and downstream output

The cache captures the admitted upstream representation before addition, substitution, SSI and compression. Cache hits use the same downstream filter stages as misses. Each stage consumes or passes the previous representation under its own media, status and encoding conditions. The composed downstream representation is marked `private, no-store`, even when the stored origin representation is publicly reusable. Authorization and Cookie continue to bypass the shared cache. The runtime retains ordinary freshness and Vary controls for origin entries.

Composed routes select the client's compression preference first, then ask for identity-coded origin bytes. GET and HEAD on those routes request a whole representation and ignore Range, If-Range, If-None-Match and If-Modified-Since. This is the native representation policy. Strong mutation preconditions remain in the request. Encoded or partial origin responses and streaming protocol content remain outside selected transformation paths. SSI and substitution clear stale integrity fields and lengths. Their validator policies can preserve Last-Modified with a weak ETag. Composed addition removes origin validators because an inclusion may depend on the client identity.

Addition retains its bounded finite-parent capture behavior. Substitution scans with a 4 KiB window and retains only unfinished matches across frames. A configured rule can use compiled expressions, ignore ASCII case, apply once per rule or repeat. A declaration replaces the inherited rule list. An empty rule list resets it. Output uses the request body resource ceiling.

## Bounded SSI

SSI supports incremental comments with split delimiters, `set`, escaped `echo` and `include virtual` from literal targets explicitly admitted in `virtual_includes`. Includes run inside the parent's generation as credential-free, same-authority child requests with existing request, capture and deadline budgets. Destination access checks still apply. Output is bounded and local variables live only in the current parser. Unsupported or malformed commands produce the error text or are suppressed by `silent_errors`. Conditional commands, blocks, file includes, nested SSI, the general variable environment, and buffer and file chunk tuning remain open.

```yaml
http_policy:
  response_trailers:
    - name: x-final-path
      value_expression: $uri
  response_trailers_inherit: merge
  substitution:
    once: false
    rules:
      - match: external-root
        replace: $host
  ssi:
    enabled: true
    virtual_includes:
      - /internal/fragment
```

[Registration and interaction obligations](../compatibility/verification-manifests.json)
