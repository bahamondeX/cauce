# Milestone 16A performance

The retained runtime is `04c5a3de1f4369cae223428f5a46e8a6ba4cfdea`. The baseline is Milestone 15 runtime `645bcaeb486db7d7736acffeba59d200921d5f78`. Allocation diagnostics use the same instrumented Linux ARM64 guest loopback workloads and the same glibc allocator interposer as the prior milestone. The body capture and regex limits remain in place. Allocation counts measure calls observed by the interposer.

## Native qualification

The local Colima guest exposed four ARM64 vCPUs and a read-only container cgroup v2 mount. The CPU isolation probes reported no isolated CPUs. The one-worker campaign needs four isolated roles and the full campaign needs twelve. Native throughput, CPU per successful request, tail latency and PSS remain open. [Host preflight](../compatibility/evidence/milestone-16a/native-preflight.txt) [Native protocol](PERFORMANCE-NATIVE.md)

## Loopback allocation diagnostics

Each cell contains three runs of 256 completed requests after 16 warm-up requests, using one Tokio worker and compact pooling. The addition cells use an HTML origin response. The enabled cell inserts the same local fragment before and after the upstream body. Both response bytes and the origin completion count are checked. Values are median allocation calls per successful request.

| Workload | Milestone 15 Full | Milestone 16A Full |
| --- | ---: | ---: |
| streaming GET | 22.355 | 22.359 |
| streaming POST | 22.023 | 22.074 |
| dynamic GET | 33.363 | 33.355 |
| pcre2 GET | 23.355 | 23.355 |
| pcre2-scan GET | 23.355 | 23.363 |
| memory POST | 31.129 | 31.105 |
| disk POST | 62.906 | 62.934 |
| addition-off GET | 22.355 | 22.359 |
| addition GET | 60.359 | 60.359 |

[Raw allocations, workload identity and executable digests](../compatibility/evidence/milestone-16a/proxy-allocations.json)
