# Milestone 16B performance evidence

The allocation diagnostics compared Full builds from `d13739e` and
`ef88cb2` in the same Linux ARM64 guest. Each measured cell used one Tokio
worker, compact pooling, a persistent HTTP/1.1 client and an independent
loopback origin. Each of three trials warmed up with 16 requests and
counted glibc allocator calls during 256 successful requests. The fixture
checked body bytes and verified the origin request count for each trial.
[Raw allocation diagnostics](../compatibility/evidence/milestone-16b/proxy-allocations.json)

| Workload | Milestone 16A.2 | Milestone 16B |
| --- | ---: | ---: |
| Streaming GET | 22.352 | 22.355 |
| Streaming POST | 22.004 | 22.004 |
| Dynamic headers GET | 33.352 | 33.355 |
| One PCRE2 candidate | 23.352 | 23.352 |
| Nine PCRE2 candidates | 23.355 | 23.352 |
| Memory capture POST | 31.035 | 31.027 |
| Disk capture POST | 62.879 | 62.734 |
| Progressive GET | 45.355 | 45.352 |
| Addition disabled | 22.352 | 22.352 |
| Addition enabled | 60.352 | 60.352 |
| Authorization | 33.355 | 33.352 |

Values are median allocator calls per successful request. The
streaming GET medians differed by one allocator call per 256-request
batch. The disk cell includes allocation activity from spool work.

With the same two upstream fields on both requests, the enabled and
disabled visibility medians were both 24.352 calls. The fixture verified
that the enabled policy hid one field and restored the other.
[Paired visibility diagnostics](../compatibility/evidence/milestone-16b/visibility-allocations.json)

The native competitive gate remains blocked. The ARM64 guest exposed four
effective CPUs, zero isolated CPUs and a read-only cgroup v2 mount. The
one-worker campaign requires four isolated roles and writable delegated
CPU accounting. Sustainable SLO goodput, CPU per success, tail latency,
PSS and multicore scaling remain open. [Native preflight](../compatibility/evidence/milestone-16b/native-preflight.txt)
