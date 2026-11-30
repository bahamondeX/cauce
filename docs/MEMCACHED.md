# Memcached retrieval

The Application and Full builds support Memcached ASCII retrieval on
HTTP routes. A retrieval route uses a compiled `memcached_key` expression
and one to sixteen `memcached` upstream peers. The same route supports
GET and HEAD. A hit returns HTTP 200 and a miss returns HTTP 404.

```yaml
proxy:
  upstreams:
    - id: object-store
      protocol: memcached
      address: "127.0.0.1:11211"
      host: "objects.internal"
      isolation: objects
      connections: 8
      idle_connections: 0
      failure_backoff_ms: 100
  routes:
    - id: object
      host: "objects.example"
      path_prefix: "/objects/"
      upstreams: [object-store]
      memcached_key: "$uri"
      http_policy:
        upstream:
          connect_ms: 500
          write_idle_ms: 500
          read_idle_ms: 500
          socket_keepalive: "off"
        memcached:
          buffer_size: 4096
          max_value_bytes: 1048576
          gzip_flag: 4
          next_upstream: [error, timeout]
          next_upstream_tries: 2
          next_upstream_timeout: 250
```

The `memcached` and shared `upstream` policy fields inherit independently
through HTTP, server and location scopes. A `bind` field accepts a
literal local IP, a local socket address or `off`. An upstream may use a
TCP address or a Unix socket. Source binding applies to TCP only.

The default header buffer is one platform page. The value limit defaults
to 1 MiB and remains bounded by the process body and buffer quotas. Gzip
is off until a nonzero flag mask matches stored flag bits. Effective
timeouts always fit the configured process limits. The default retry
conditions are `error` and `timeout`. The other conditions are
`invalid_response`, `not_found`, and `off`. A zero tries or timeout
setting relies on the configured peer list or the request deadline.

Cauce escapes command delimiters and rejects wire keys longer than 250
bytes. It verifies the key, numeric flags, length and terminal marker
under the shared memory budget before delivering the value. Each
exclusive connection serves a single retrieval. A cancelled request
releases the socket and any memory it reserved. The gateway issues only
`get`. Configure values directly in Memcached.

Retrieval routes are independent of the HTTP representation cache. Native
caps, source-binding restrictions and downstream response commitment
bound the compatibility scope. [Registration contracts](../compatibility/verification-manifests.json)
