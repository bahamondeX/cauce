# HTTP execution engine

The listener validates an external request, admits it once, and fixes its connection identity, request identity, generation, and absolute deadline. Dispatch selects a compiled route from that generation. A terminal transition returns the next typed dispatch to the same driver loop. The driver drops the old dispatch before running the next location, resetting capture bindings and destination policy without growing the call stack.

## Terminal navigation

Location rewrites, named locations, error pages, terminal file selection, index reselection, and authorized upstream redirects share ten transitions. A URI transition keeps the original admitted target available as `$request_uri`. Routing, cache keys, and access checks use the current location and target. A named transition keeps the current URI and arguments. The destination evaluates its own access and response headers.

```yaml
http_policy:
  error_pages:
    - statuses: [404, 410]
      target: /errors/missing?origin=gateway
    - statuses: [503]
      target: "@fallback"
      response_status: destination
  recursive_error_pages: false
  intercept_errors: false
```

An error page can keep the source status, use the destination status, set an explicit status, or issue an absolute HTTP or HTTPS redirect. A URI error page uses GET for other methods and keeps HEAD. Named entry preserves the method. A body already sent upstream cannot be replayed into a named destination. The error page list replaces the inherited list when declared, and an empty list clears it. The recursion and interception flags inherit independently.

Static content accepts ordered `try_files` candidates and one `try_files_terminal` URI, named location, or status. Dynamic candidates use the compiled post-access expression phase. Relative index reselection is opt-in through `index_reselect: true`. Candidate opens remain descriptor-relative and reject symlinks. Each destination that serves a file repeats confinement checks. The previous direct static serving behavior remains the default for configurations without these options.

An upstream can issue an internal redirect only on a route with `http_policy.trust_upstream_redirect: true`. It must name a same-authority location marked internal. Cauce removes client-supplied X-Accel fields from upstream requests and strips upstream control fields before sending responses. Discarded upstream bodies do not return an incomplete connection to the pool. Source routes using upstream redirects or status interception have caching disabled through configuration validation. Access policy is evaluated before processing a cache hit at the destination.

## Response handling

Direct and cached responses share header preparation, gated additions, request identity, completion, and compression. Authorization, ordered access and rate-limit rejections use the route header policy. Connection and pre-commit header failures can select a configured error page. ACME, WebSocket upgrades, gRPC and trailers retain their protocol rules.

The addition filter supports bounded before and after inclusions for selected successful media types. The main response streams between the child bodies. The default filter type is text/html. It preserves the main trailers after the suffix. HEAD applies the header policy without fetching children. The native representation stages can compose addition with an origin-only cache and downstream compression. [Representation stages](FILTER-REPRESENTATIONS.md)

[Subrequests](SUBREQUESTS.md) [Authentication](AUTHENTICATION.md) [Schema](../schemas/cauce.schema.json)


A configured error-page status applies when its destination sends a
representation, including a direct error body or an unintercepted
upstream error. A destination that generates a new special response
retains its own status. The controlled comparisons exercise both paths.
[Registration evidence](../compatibility/evidence/milestone-15/release-dashboard.json)

## Addition and parent lease ownership

While a before-body inclusion waits, an eligible parent with a declared
body of at most 64 KiB can advance into process-budgeted memory. This
lets the parent release the sole upstream lease before the child
acquires it. Downstream delivery still starts with the child bytes.
The same process budget covers captured child output through the
lifetime of the last downstream reference. A 4 MiB pool bounds the
sum of active and retained captures across reloads. Streaming parents
that lack a known small length keep the bounded child deadline and
can fail after headers if a child cannot acquire its origin.

## Compiled directory policies

Set `http_policy.index` to an ordered list of relative filenames, compiled expressions or absolute origin-relative URI targets. A declaration replaces the inherited list. A selected file or URI reenters routing through the same index transition budget and applies the destination's access policy. Static file serving opens the selected path again through the document root; a successful candidate lookup never authorizes an unconfined open.

`random_index: true` is a location policy. It searches the eligible ordinary files before the ordered index list and excludes hidden names and symbolic links. `autoindex` supports `enabled`, `format`, `exact_size` and `localtime` as independently inherited fields. The available formats are HTML, XML, JSON and JSONP. JSONP accepts a single identifier or a dotted identifier path. Enumeration rejects directories that exceed 4,096 scanned entries or 1,024 eligible entries. See the scoped directory contracts for remaining differences.

For addition use `http_policy.addition.inherit: true` to merge the before target, after target and media types independently. A `false` target clears only that position, and `addition: false` disables the plan. Existing declarations retain their replacement defaults. Reference range, conditional and filter-order semantics remain scoped.
