# Milestone 13 performance and release evidence

The staged runtime is `982662f3949371cb70ab88379130052e469176ed`. Linux Full and Core were built from that Git tree for ARM64 and AMD64. The lockfile SHA-256 is `a14ed7e7979e6639a911f98d152e7f3cb1e540173949c53cdae52af6ea619a14`. Each Linux staging directory contains a `SOURCE` receipt and `SHA256SUMS`. [OCI manifest, config, layer and executable identities](../bench/program/evidence/milestone-13/oci-identities.json)

Both distributions passed the ARM64 OCI checks in the local Linux VM and the AMD64 checks under emulation. The checks covered startup, readiness, TLS, PCRE2 captures, installed binary digests, UID and filesystem permissions, SQLite 3.54.1 and clean shutdown. The ARM64 Full binary also passed separate real tmpfs ENOSPC recovery checks for the disk cache and the upstream spool. These are functional checks on the local execution environment.

## Allocation diagnostics

The allocation cells ran in the local Linux ARM64 guest. A glibc interposer counted allocation calls in the exact proxy executable. Each cell used a single persistent HTTP/1.1 downstream connection, a local origin, one Tokio worker, 256 successful measured requests and 16 warm-up requests. The table shows medians of three cells per mode. Timings from instrumented runs were excluded. [Raw allocation measurements](../bench/program/evidence/milestone-13/allocations.json) [Reproduction harness](../bench/program/allocation-proxy.py)

| Executable and route | Method | Allocation calls per successful request |
| --- | --- | ---: |
| Milestone 12 Full, streaming | GET | 22.352 |
| Milestone 13 Full, streaming | GET | 22.352 |
| Milestone 13 Core, streaming | GET | 22.352 |
| Milestone 13 Full, dynamic request and response headers | GET | 33.352 |
| Milestone 13 Core, dynamic request and response headers | GET | 33.352 |
| Milestone 12 Full, one PCRE2 match | GET | 26.352 |
| Milestone 13 Full, one PCRE2 match | GET | 26.352 |
| Milestone 13 Full, eight PCRE2 misses and one match | GET | 50.352 |
| Milestone 12 Full, streaming | POST | 22.004 |
| Milestone 13 Full, streaming | POST | 22.004 |
| Milestone 13 Full, request and response captured in memory | POST | 49.742 |
| Milestone 13 Full, request and response spilled to disk | POST | 59.793 |

One PCRE2 match with a named capture added four allocation calls per request in this fixture. Each of the eight additional no-match candidates added about three calls. The gateway retains its per-match context and capture data ownership, interpreter limits and fail-closed behavior. A separate Darwin ARM64 probe linked the production PCRE2 static archive. Across 2,048 samples, the adversarial pattern consistently returned the resource-limit verdict. It consumed at most 13,089 callout steps, with 200 µs p99 and 592 µs maximum observed latency. The short match and no-match samples average batches of 64 calls to reduce clock quantization. [Interpreter samples](../bench/program/evidence/milestone-13/pcre-interpreter.csv)

## Native campaign

The native ARM64 inputs are staged in `work/milestone-13/native-inputs/arm64`. They include the candidate Full and Core, Milestone 12 `8fa28c7`, historical Cauce `47da8fe`, NGINX OSS 1.30.8, HAProxy 3.4.8, Pingora 0.9.1 and the open-loop generator. The bundle includes binary and harness checksums. The local machine has a virtualized Linux environment. The native campaign has zero measured matched pairs.

On a dedicated native Linux host with twelve available CPU roles and an empty delegated cgroup v2 subtree, verify `SHA256SUMS` and run from the staged directory with a repository-local interpreter:

```sh
"$CAUCE_NATIVE_PYTHON" -IB bench/program/native-first-pass.py "$PWD/bin" "$CAUCE_RESULTS/first-pass" \
  --proxy-cgroup-root "$CAUCE_CGROUP_PARENT"
"$CAUCE_NATIVE_PYTHON" -IB bench/program/audit-native-first-pass.py "$CAUCE_RESULTS" "$CAUCE_RESULTS/offer-audit"
```

The runner starts generator, origin and proxy on separate CPU roles. Its matched cells use 60-second offers, direct controls at twice the target rate, randomized order, and seven valid pairs before reporting paired confidence intervals. The auditor checks all warm-up and measured offers. Cgroup CPU time, percentile latency, memory and reuse are retained per accepted cell. The first comparison is Cauce versus NGINX on cleartext HTTP/1.1. Native TLS, buffered, application gateway and gRPC campaigns still require calibrated adapters and capacity runs. The historical 13% observation applies to its original run at `47da8fe`.

## Compatibility artifacts

The controlled Darwin ARM64 Full run binds both executables to source, build commands and digests. The release dashboard reflects its seven scoped passes and zero fully qualified registrations. The portable bundle preserves synthetic stimuli and compared observations. The inventory delta is independent of the live qualification report. [Release dashboard](../compatibility/evidence/milestone-13/release-dashboard.json) [Portable evidence](../compatibility/evidence/milestone-13/qualification-bundle.json) [Inventory delta](../compatibility/evidence/milestone-13/inventory-delta.json)

The extended Darwin and Linux ARM64 references each confirmed 907 out of 907 parser probes. They built 107 and 111 modules respectively, covering 113 of the 120 inventoried modules across both variants. Previously unavailable scalar cases were in DAV, gRPC, proxy TLS, random index, slice, substitution, uWSGI TLS and XSLT. The unbuilt modules require the Windows or Solaris event backends or optional Perl embedding, GeoIP or gperftools development libraries. The Linux build includes epoll and the QUIC eBPF module. Compilation alone leaves eBPF runtime qualification open. [Build identities and module matrix](../compatibility/evidence/milestone-13/reference-matrix.json)


## Regression and security

Formatting, strict Clippy and all-target Rust tests passed. Profile checks validated Core, Web, Network, Edge, Application and Full. The protocol checks covered HTTP/1.1, HTTP/2, gRPC, HTTP/3, TLS and mTLS, WebSocket, SSE, TCP, UDP, mail, static content, compression, caching, FastCGI, uWSGI and SCGI. The Linux routing and gateway comparisons passed with both pool strategies. The collector passed recovery, storage and the local synthetic Connectivity client contract.

The RustSec audit found zero advisories affecting the unchanged lockfile in the snapshotted database. The SBOM includes the bundled PCRE2 interpreter. ASan and UBSan covered 100,000 PCRE2 attempts. The address-sanitized application wire and HTTP/2 header observer targets each completed 100,000 cases. [Validation and advisory summary](../bench/program/evidence/milestone-13/validation-summary.json)

## Milestone 13B diagnostics

PCRE2 uses reusable interpreter scratch local to the calling worker thread. The per-match callout pointer is cleared and capture offsets are copied out before the scratch can be reissued. The match, depth and heap limits remain unchanged. No regex scratch is created by a literal route. Allocation diagnostics use the glibc interposer in the local Linux ARM64 guest. Darwin timing cells experienced substantial host contention and do not establish a latency gain.

The slow-client finite-capture probe held an 8 MB response on the downstream connection while eight additional requests completed on the same single upstream socket. This demonstrates reuse under a bounded fixture, not sustainable native goodput.

The native campaign remains blocked on dedicated Linux hardware. The local Docker engine reports four ARM64 virtual CPUs, while the existing campaign requires twelve available CPU roles. No competitive capacity or CPU result was collected.

### Allocation comparison

The exact Linux ARM64 Full candidate `51cbc17` and Milestone 13 Full `982662f` completed 10,752 measured loopback requests in 42 cells. Both used compact pooling, one Tokio worker, 16 warm-up requests and 256 measured requests per cell. The table shows the median allocation calls per successful request from three repetitions. [Raw allocation observations](../compatibility/evidence/milestone-13b/proxy-allocation-diagnostics.json) [Linux build identity](../compatibility/evidence/milestone-13b/linux-arm64-full.source.txt)

| Route and method | Milestone 13 | Milestone 13B | Change |
| --- | ---: | ---: | ---: |
| Streaming GET | 22.355 | 22.359 | +0.004 |
| Streaming POST | 22.020 | 22.027 | +0.008 |
| Dynamic headers GET | 33.359 | 33.359 | 0.000 |
| One PCRE2 match GET | 26.359 | 23.355 | −3.004 |
| Eight PCRE2 misses and one match GET | 50.359 | 23.359 | −27.000 |
| Memory capture POST | 49.004 | 31.133 | −17.871 |
| Disk capture POST | 59.688 | 62.742 | +3.055 |

The standalone bridge diagnostic counted 804,970 baseline calls and 22 candidate calls over 268,320 matches per cell. Both observed the same verdicts and at most 13,089 callouts in the bounded backtracking case. Disk capture incurred about three more calls per exchange under the retained ownership model. These runs establish allocation counts for the test workload. Native throughput, CPU cost and latency remain unmeasured. [Standalone bridge observations](../compatibility/evidence/milestone-13b/pcre-allocation-diagnostics.json)
