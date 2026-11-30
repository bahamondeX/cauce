![Cauce: a self-hosted Rust reverse proxy](docs/assets/cauce-cover.svg)

**English** · [Español](README.es.md) · [Product brief (PDF)](docs/CAUCE-brief.pdf) · [Docker Hub](https://hub.docker.com/r/obahamondev/cauce/tags)

Cauce is an Apache-2.0 reverse proxy for teams that want one front door for HTTP APIs and long-lived streams. Run it on your infrastructure, describe routes in versioned YAML, and see how traffic moves through your services.

## What you can do

| Need | Capabilities of the current development checkpoint |
| --- | --- |
| Put one entry point in front of several services | Exact host and longest path-prefix routing, round-robin or least-inflight balancing, and pooled upstream connections over TCP or Unix sockets. |
| Serve more than short HTTP requests | HTTP/1.1, HTTP/2, gRPC, WebSocket upgrades, and Server-Sent Events. Bodies can stream without buffering the whole response. |
| Change routes without an avoidable restart | Check YAML or legacy TOML offline. Reload compatible configuration and TLS material atomically; an invalid candidate leaves the current configuration running. |
| Operate it yourself | Inbound HTTPS, configurable upstream TLS with certificate and hostname verification, graceful draining, Prometheus metrics, and optional structured JSONL access logs and collector. |

## Direct HTTP/1.1 in v0.10.0

Cauce uses the direct transport by default for eligible HTTP/1.1 requests over TLS. Hyper serves requests outside that path, including HTTP/2 and uploads. Set `CAUCE_DISABLE_DIRECT_HTTP1=1` to disable the direct transport process-wide, or set `direct_http1: false` in YAML (`direct_http1 = false` in TOML) for a single route.

Once a request reaches the origin, the direct transport can stream responses on the same upstream connection with one dispatch. This includes 404 responses, bodies larger than 8 KiB, 204/304, and chunked responses with trailers. For an EOF-delimited response, Cauce streams through EOF and closes the downstream connection.

| Verified on Colima Linux ARM64 | 40 TLS clients | 100 TLS clients |
| --- | ---: | ---: |
| Connection future | 2,528 B | 2,528 B |
| Allocation calls per GET | 2.000 | 2.000 |
| Drained RssAnon | 1,280 KiB | 1,920 KiB |

The measurements use the qualified direct HTTP/1.1 path with 1 KiB responses. The product default passed the TLS continuity and fallback tests.

### Run the Docker Hub image

The public [`obahamondev/cauce:v0.10.0` image](https://hub.docker.com/r/obahamondev/cauce/tags) is available for Linux ARM64 and AMD64. It is an installable container, not a hosted Cauce service.

Use a YAML configuration with an upstream reachable from the container and a listener on `0.0.0.0:8080`. If the configuration enables HTTPS, mount its certificate and key at the paths it specifies.

```sh
docker run --rm --name cauce -p 127.0.0.1:8080:8080 \
  --mount type=bind,src="$PWD/cauce.yaml",dst=/etc/cauce/cauce.yaml,readonly \
  obahamondev/cauce:v0.10.0 /etc/cauce/cauce.yaml
```

## Try it locally

With Docker and Docker Compose:

```sh
git clone https://github.com/bahamondeX/cauce.git
cd cauce
docker compose up --build -d
curl -fsS http://127.0.0.1:8080/
curl -NsS --max-time 5 http://127.0.0.1:8080/sse
docker compose down
```

> **Collector safety:** Use the default Compose profile for this quickstart. The optional collector now links SQLite 3.54.1 in the development checkpoint; see [remediation evidence](docs/SQLITE-SECURITY.md).

The example exposes the proxy on loopback and includes sample backends. The SSE example uses a five-second limit so it does not hold the terminal open. For a native build with Rust 1.89 or newer:

```sh
cargo build --release --locked
cargo run --locked -- check examples/cauce.yaml
cargo test --locked
```

## Evidence and boundaries

The current development checkpoint supports HTTP/1.1, HTTP/2, downstream HTTP/3, gRPC, WebSocket, SSE, static files, memory and disk caching, compression, TCP/UDP, TLS passthrough, Stream TLS, mTLS, ACME HTTP-01, FastCGI, uWSGI, SCGI and mail proxying. See [STATUS.md](STATUS.md) and the [Milestone 11 report](docs/PERFORMANCE-MILESTONE-11.md) for tested scope and limitations.

Cauce 1.0 remains unqualified. Complete NGINX behavioral parity, current native competitive performance and multicore scaling remain open. The bilingual product brief describes this public development snapshot and does not qualify it for production.

[Configuration](docs/CONFIGURATION.md) · [Architecture](docs/ARCHITECTURE.md) · [HTTP/2 and gRPC](docs/HTTP2.md) · [Observability](docs/LOGGING.md) · [License](LICENSE)

A separate [historical AMD64 benchmark](docs/CAUCE-benchmark-note.md) documents a CPU/latency tradeoff for an unreleased build, not the public release.
