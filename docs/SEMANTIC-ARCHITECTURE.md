# Semantic architecture

## HTTP configuration compiler

`Config::load` reads bounded YAML or TOML and hands a declared configuration to the compiler on a blocking preparation thread. `DeclaredConfig` resolves HTTP policies, server policies keyed by the configured authority and a validated parent-first location tree. `EffectiveConfig` holds the result of those merges. `CompiledConfig` pairs validated effective values with route, expression and policy indexes. Startup and SIGHUP use the same compiler. Reload prepares the whole candidate before the published generation changes.

Response additions inherit by default, replace on a local declaration, and support explicit off and append modes. The append order is local entries followed by inherited entries. The merge mode itself inherits. An explicit empty list clears inherited additions in replace mode. A native `default_type: default` resets the media type to the content handler's native fallback. Other explicit media types override the nearest value and remain subordinate to a handler's explicit type or known extension. `internal: false` disables an inherited native flag. Legacy allowlists, rate zones, header edits and new ordered access policies retain their own merge rules.

An explicit `index` list replaces its inherited list. Autoindex settings
merge field by field, and random index selection can be set at location
scope. Addition keeps its existing replacement mode and supports opt-in
field inheritance, including an independent reset at either insertion
point. The compiler resolves these options before request dispatch.

`cauce explain CONFIG` emits validated route policy origins and counts. It omits expression sources, header values, media types, credentials and key paths. Request workers use only the resolved generation.

## Expression evaluation and maps

Numeric variable identifiers refer to built-ins and immutable user definitions. The compiler checks variable availability by phase and rejects dependency cycles or depth above twelve. Programs support bare and braced variables. Whole-value uppercase environment references retain YAML behavior in expression fields. Literal-only programs keep prebuilt bytes. A request constructs an evaluation context when a selected consumer needs dynamic evaluation. Computed user values are memoized for the current input and dependent volatile values are recomputed. A location rewrite or named transition installs a fresh capture binding and discards the previous evaluation context.

`$request_uri` provides the original admitted request target. `$uri` is the current admitted path and `$args` is its current query. Cauce rejects selected ambiguous paths before routing and preserves its own URI admission rules. `$authority`, `$host`, `$server_name`, `$socket_peer` and `$remote_addr` expose their separate inputs. The current consumers are direct bodies, origin-relative redirect and rewrite targets, and validated response additions. The phase model reserves upstream and response variables. Those later-phase consumers and invalidation across upstream attempts remain open.

Before regex search, maps look up case-insensitive exact strings, the longest leading wildcard and then the longest trailing wildcard. Ordered regex entries can populate the active expression capture binding. If a regex result has no requested capture the value is empty. Values are evaluated lazily. Dynamic work is limited to 512 expression operations, 65,536 aggregate produced bytes and 16,384 bytes per expression. The PCRE2 budget is shared with route selection.

## PCRE2 interpreter

The gateway builds the pinned PCRE2 10.49 eight-bit interpreter from vendored sources. Existing regex locations use Rust regex by default. A location selects PCRE2 with `regex_engine: pcre2`. Regex server names and explicit regex map entries use PCRE2. Literal indexes retain priority and stay outside the interpreter.

The bridge bounds patterns to 256 source bytes, 32 KiB of compiled code and sixteen groups. It bounds subjects to 8 KiB, and each request can submit 64 candidates and 64 KiB of candidate input. The interpreter uses automatic callouts with a shared 16,384-step allowance, an 8,192 match limit, depth 96 and 128 KiB of backtracking heap per candidate. Compiled code is immutable. Each call has private match data and copies capture offsets into bounded storage. The interpreter runs without JIT and rejects inline UTF and UCP mode. A route match error stops selection and returns an error response. [PCRE2 API and limits](https://www.pcre.org/current/doc/html/pcre2api.html).

## HTTP execution and upstreams

A declared exact server can run a server rewrite before selecting its first location. A typed transition subsequently admits internal or named entry. Location transitions share a ten-hop limit. External entry checks the selected route before its rewrite. Request headers supply no authority to create a typed transition.

Redirects use the route's response headers and local response completion. ACME HTTP-01 keeps its own response and cache policy while sharing request identity, telemetry and permit ownership. WebSocket upgrades retain their distinct lifecycle. General subrequests and terminal `error_page` and `try_files` transitions remain open.

Access evaluates ordered IP rules against the trusted resolved client identity. Native method-specific rules replace the base list for their exact method. A location `limit_except` policy can select an alternate list for other methods. Existing allowlists remain additional requirements. Basic authentication and bounded authorization subrequests participate in native `satisfy` composition. [Authorization assignments](AUTHENTICATION.md)

HTTP, server and location declarations compile to a per-route upstream policy. Individual fields inherit independently. Pool acquisition, DNS, connection, TLS, request, header and idle limits are distinct. Application gateways time wire progress within their own framing. HTTP body adapters time frame progress. Opt-in shared buffering captures bodies through process-wide quotas and anonymous files. The request path invokes response-phase expressions after selecting the response. [Source-derived upstream policy inventory](../compatibility/upstream-policy-families.json).

## Compatibility evidence

The registry separates the fixed inventory, implementation mapping and evidence scope. The scalar generator recognizes pinned setters and literal merge defaults by their source fields and lines. Its generated cases describe parser obligations. Selector-based graph edges remain dependency hypotheses.

Live qualification independently builds both engines and verifies exact artifact identities, harness inputs and declared cases. Modules require a separate interaction contract and accounting for the complete registration set. [Proof integrity](COMPATIBILITY-PROOF-INTEGRITY.md), [generated scalar contracts](../compatibility/reviewed-scalar-contracts.jsonl), [dependency graph](../compatibility/semantic-dependency-graph.json).

This example shows the fields under `proxy`. Routes retain their existing listener and resource settings.

```yaml
http_policy:
  response_add_inherit: merge
  response_add:
    - name: X-Region
      value_expression: "${region}"
maps:
  region:
    source: "$host"
    hostnames: true
    default: unknown
    entries:
      - key: ".eu.example.test"
        value: eu
server_policies:
  api.eu.example.test:
    default_type: application/json
routes:
  - id: status
    host: api.eu.example.test
    path_match: exact
    path_prefix: /status
    content:
      type: direct
      status: 200
      body_expression: '{"region":"${region}","path":"${uri}"}'
```

## Terminal navigation and authorization values

The request driver handles its next typed location without entering a nested driver call. The initial URI remains available as `$request_uri`, while route selection and caching use the effective URI. Destination changes recreate captures and location policies. Authorization assignments introduce a post-access phase. Static candidate expressions, direct content and upstream header expressions can read those values. Rewrite expressions cannot read a value produced by a later authorization child. [Execution engine](HTTP-EXECUTION-ENGINE.md) [Authentication](AUTHENTICATION.md)
