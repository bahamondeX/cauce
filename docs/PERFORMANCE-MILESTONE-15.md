# Milestone 15 performance

The immediate baseline is Milestone 14 runtime
`70dd24d37aa227a64eb2683de5b873a7bd95bf4e`. The retained candidate is
`645bcaeb486db7d7736acffeba59d200921d5f78`. Compact pooling remains the
default. The candidate retains the literal routing index, bounded
thread-local PCRE2 scratch and the unchanged streaming proxy body path.
The new capture reservation runs for opted-in HTTP subrequests and
eligible before-body additions.

## Allocation diagnostics

The exact Linux ARM64 Full builds ran in the same Colima guest with
compact pooling and one Tokio worker. The interposer counted 10,752
successful measured requests over 42 cells. Each cell used 16 warm-up
requests and 256 measured requests. The table reports the median of
three repetitions for each workload and build.

| Workload | Milestone 14 | Milestone 15 |
| --- | ---: | ---: |
| Streaming GET | 22.352 | 22.352 |
| Streaming POST | 22.004 | 22.004 |
| Dynamic headers GET | 33.352 | 33.352 |
| One PCRE2 candidate GET | 23.352 | 23.352 |
| Nine PCRE2 candidates GET | 23.352 | 23.352 |
| Memory capture POST | 31.020 | 31.012 |
| Disk capture POST | 62.945 | 62.852 |

The streaming, dynamic-header and regex medians were identical in this
campaign. These measurements count allocation calls per request on local
loopback and do not estimate throughput or CPU cost.
[Raw allocation observations](../compatibility/evidence/milestone-15/proxy-allocations.json)

## Native qualification

The local Colima arm64 guest exposes four virtual CPUs and a cgroup v2
mount without delegation in the test container. Dedicated native hardware
remains the blocker. The one-worker campaign needs four dedicated roles,
and the multicore campaign needs twelve. The existing runner uses
60-second measured windows, complete offer accounting, randomized matched
pairs, direct controls and cgroup CPU accounting. Competitive SLO
goodput, CPU per successful request, p99, p99.9, PSS and multicore
scaling remain open.
[Native runner](../bench/program/native-first-pass.py)
[Preflight](../compatibility/evidence/milestone-15/native-preflight.txt)
