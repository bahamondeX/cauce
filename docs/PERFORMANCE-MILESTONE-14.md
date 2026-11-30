# Milestone 14 performance

The comparison baseline is Milestone 13B runtime `51cbc17b11ade56e6da866bf2689e237dde6c4a7`. The engine keeps the ordinary request in its native protocol body type. Type erasure occurs after a terminal transition or when creating an admitted child. Disabled authorization, mirroring and body filters start no tasks. The literal route index and bounded thread-local PCRE2 interpreter scratch are retained.

The optional one-worker native runner assigns four distinct CPU roles to the proxy, generator, backend and sampler. It requires delegated cgroup v2 accounting. The existing multicore campaign retains its twelve-role layout. Both run the independent direct controls, 60-second matched cells and randomized order and keep at least seven valid pairs for paired estimates. The native Linux hardware gate remains open. The four-vCPU local guest is available for functional and allocation diagnostics. [Runner](../bench/program/native-first-pass.py) [Offer auditor](../bench/program/audit-native-first-pass.py) [Milestone 13B baseline](PERFORMANCE-MILESTONE-13.md#milestone-13b-diagnostics)


## Local allocation diagnostics

The Linux ARM64 guest compared the exact Full builds of Milestones 13B and 14 with compact pooling and one Tokio worker. The glibc interposer counted 10,752 measured loopback requests in 42 successful cells. Each cell used 16 warm-up requests and 256 measured requests. The medians below use three repetitions per mode. The instrumented run records allocation counts and does not qualify timing or CPU cost. [Raw allocation observations](../compatibility/evidence/milestone-14/proxy-allocations.json) [Linux build identity](../compatibility/evidence/milestone-14/linux-arm64-full.source.txt)

| Workload | Milestone 13B | Milestone 14 | Change |
| --- | ---: | ---: | ---: |
| Streaming GET | 22.363 | 22.359 | -0.004 |
| Streaming POST | 22.016 | 22.008 | -0.008 |
| Dynamic headers GET | 33.355 | 33.355 | +0.000 |
| One PCRE2 match GET | 23.359 | 23.355 | -0.004 |
| Eight PCRE2 misses and one match GET | 23.359 | 23.355 | -0.004 |
| Memory capture POST | 31.164 | 31.070 | -0.094 |
| Disk capture POST | 62.656 | 62.645 | -0.012 |

The streaming GET and POST medians stayed within 0.01 allocations per request of the measured baseline. Dynamic headers and the nine-candidate PCRE2 case also stayed within 0.01.
