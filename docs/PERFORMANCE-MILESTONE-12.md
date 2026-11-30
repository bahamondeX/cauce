# Milestone 12 performance

Competitive performance qualification remains open. The available machine is an Apple M2 running macOS. Its ARM64 Linux guest identifies as Apple Virtualization. The guest provided release and interoperability tests. The retained native campaign has zero completed matched pairs for this runtime.

## Local diagnostics

An allocation counter measured 1,000 repetitions of compiled literal route selection and cloning a shared literal expression buffer. This loop allocated zero Rust heap objects. The buffer's first clone allocated one 24-byte shared-owner record. The loop excludes HTTP framing, request identity generation and response delivery. The measured allocation counts apply to the isolated path.

The Darwin ARM64 Full release at `8fa28c7c80202031e07a1adb55b8d665d4543f27` ran alternating single-client loopback HTTP/1.1 cells. Each cell had 2,048 measured requests following 64 warm-up requests, with access logs disabled. Both variants emitted the same body.

| Variant | Cell p50 range | Cell p99 range |
| --- | ---: | ---: |
| Literal body | 58–75 µs | 0.24–1.12 ms |
| Evaluated body | 60–82 µs | 0.13–2.05 ms |

All requests returned the expected response. The tail ranges overlap substantially. The cells give local expression-path diagnostics and leave capacity and comparative CPU efficiency undetermined. Samples and identities are in `work/milestone-12/expression-loopback.jsonl` and `work/milestone-12/static-allocations.log`.

Literal routes continue through the existing exact and prefix indexes before any regex candidates. Disabled access, map and expression policies add no locks. Compact remains the production pool layout. The generation lock, HTTP/2 scans, pool sorting, shared notifications, request ID formatting, context ownership and header copies remain profiling candidates.

## Native campaign inputs

The staged ARM64 input directory is `work/milestone-12/native-inputs/arm64`. The manifest verifies the current Full executable from `8fa28c7` and the retained `47da8fe` executable, NGINX OSS 1.30.8, HAProxy 3.4.8 and Pingora 0.9.1 fixtures. It records adapter binaries, runtimes and the generator separately. The Linux ARM64 and AMD64 Full and Core artifacts and their source identities are under `work/milestone-12/linux`.

Use a dedicated native Linux host with the CPU roles in the runner available, and an empty delegated cgroup v2 subtree. From the Cauce root, set `CAUCE_NATIVE_PYTHON` to an absolute repository-local interpreter and `CAUCE_CGROUP_PARENT` to the delegated cgroup. Verify the staged checksums before using the inputs.

```sh
export TMPDIR="$PWD/work/milestone-12/tmp"
export PATH="$PWD/work/milestone-12/native-inputs/arm64/bin:$PATH"
"$CAUCE_NATIVE_PYTHON" "$PWD/bench/program/native-first-pass.py" \
  "$PWD/work/milestone-12/native-inputs/arm64/bin" \
  "$PWD/work/milestone-12/native-results/arm64" \
  --proxy-cgroup-root "$CAUCE_CGROUP_PARENT"
```

The primary cell compares Cauce and NGINX HTTP/1.1 with the same cleartext echo traffic, one worker, logs off and matched limits for the shared fixture. Run the equivalent workload before extending the claim to TLS or additional adapters. Each matched cell surrounds a 60-second target with direct generator and backend controls. The target starts in a dedicated cgroup, so `cpu.stat` measures its CPU time over the offer window. The auditor checks every offered request, including warm-up. The summary keeps rejected trials and requires seven valid pairs. It reports p50 to p99.9, CPU time per success, RSS, PSS, private memory and connection reuse.

The runner also stages Cauce scaling at one, two, four and eight workers and runs the historical and reference fixtures. Reference adapter behavior and capacity limits need verification under overload before promoting their capacity measurements. Performance counters and allocation profiling run in separate campaigns. The historical 13% CPU observation remains scoped to `47da8fe` and its original AMD64 cell.

[Native host and campaign method](NATIVE-LINUX-BENCHMARKS.md), [capacity runner](../bench/program/native-first-pass.py), [separate profiling runner](../bench/program/native-profile-staged.sh), [reference profiles](../bench/program/references/README.md).
