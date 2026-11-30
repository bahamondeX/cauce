# Milestone 16A.2 performance

The immediate baseline is Milestone 16A runtime `04c5a3de1f4369cae223428f5a46e8a6ba4cfdea`. The candidate is `d13739e366286af6a737ccb935164e73ffa377d5`. Allocation diagnostics use instrumented Linux ARM64 guest loopback with one Tokio worker and compact pooling.

## Native competitive qualification

The Colima guest exposes four virtual CPUs, no isolated CPU roles and a read-only container cgroup v2 mount. The dedicated one-worker and twelve-role multicore campaigns remain blocked. CPU time per success, sustainable SLO goodput, latency percentiles and memory measurements from a qualified native comparison remain open. [Host preflight](../compatibility/evidence/milestone-16a2/native-preflight.txt) [Native protocol](PERFORMANCE-NATIVE.md)

## Local allocation diagnostics

Each cell completed three runs of 256 successful requests after 16 warm-up requests. The enabled filter cells check payload bytes or trailer framing. The SSI cell contains local set and echo commands. Authorization uses a bounded local child. Counts are median allocator calls per successful request.

| Workload | Milestone 16A Full | Milestone 16A.2 Full |
| --- | ---: | ---: |
| streaming GET | 22.352 | 22.352 |
| streaming POST | 22.004 | 22.004 |
| dynamic GET | 33.359 | 33.352 |
| pcre2 GET | 23.352 | 23.352 |
| pcre2-scan GET | 23.355 | 23.355 |
| memory POST | 31.035 | 31.055 |
| disk POST | 62.781 | 62.785 |
| addition-off GET | 22.352 | 22.355 |
| addition GET | 60.352 | 60.352 |
| filters-off GET | 22.352 | 22.352 |
| auth GET | 33.352 | 33.352 |
| substitution GET | — | 48.352 |
| ssi GET | — | 40.352 |
| trailer GET | — | 38.465 |

Measurements for substitution, SSI and trailers use the retained implementation. The disabled HTML control runs on both builds. [Raw allocation records](../compatibility/evidence/milestone-16a2/proxy-allocations.json)
