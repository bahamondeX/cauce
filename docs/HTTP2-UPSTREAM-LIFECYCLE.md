# HTTP/2 and gRPC upstream connection lifecycle

The Milestone 14 probe used a small handcrafted HTTP/2 peer and observed
a fresh NGINX connection on the second request. Milestone 15 repeated
the comparison using independent Node.js HTTP/2 clients and origins
backed by nghttp2. The origin reads each request to END_STREAM, sends
response DATA and real gRPC trailers, and records SETTINGS acknowledgement.
A local observer reads SO_KEEPALIVE for the gateway-side TCP socket.

Both gateways kept the initial socket's enabled keepalive flag when a
second route with keepalive off reused it. The reused stream ID was 3
after a fresh stream ID of 1. A separate pool with keepalive off opened
a fresh socket with the flag disabled. After the origin sent GOAWAY,
the next request used a different session. The reused NGINX sessions
had acknowledged SETTINGS by the next exchange. Fresh NGINX sessions
could finish a response before the origin observed the acknowledgement.
Cauce acknowledged SETTINGS before responding in the observed runs.

The pinned gRPC and proxy HTTP/2 upstream modules admit reuse after
stream completion, queued control output and GOAWAY checks. The old
peer's result did not reproduce when both exchanges completed with
standard response framing. The controlled matrix now covers cleartext
and verified TLS HTTP/2 in both modules, while the separate lifecycle
probe observes SETTINGS, session IDs and retirement after GOAWAY.

[Controlled dashboard](../compatibility/evidence/milestone-15/release-dashboard.json)
[Lifecycle observations](../compatibility/evidence/milestone-15/h2-keepalive-observations.json)
[Independent origin and client](../tests/compatibility/h2_keepalive_origin.mjs)
