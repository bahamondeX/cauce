# Disk-backed HTTP cache

Add `disk.directory` and `disk.max_size` under a route's `cache`.
The configured directory is dedicated to one route and must be an absolute,
private, service-owned path under operator-controlled parent directories.
The cache creates the final directory when its parent exists. A process
holds one exclusive lock per configured directory.

The memory cache remains the first tier. After memory eviction, the lookup
can restore an eligible representation directly from disk. Both tiers use
the same method, authority, scheme, URI, Vary, authorization, freshness,
and stale policies. The existing `max_entry_size` applies to the body.
Each file also has bounded metadata and a SHA-256 checksum. Cauce counts
both an existing object and its staged replacement against the zone quota.
Up to 16 disk zones may total no more than 64 GiB in one configuration.

Disk work runs on bounded blocking workers. Completed bodies are eligible
for persistence. The writer reserves key and quota under the index
mutex, then writes and syncs its temporary file outside the mutex.
It rechecks its fence before atomic rename and index publication.
Overlapping writes of the same key use one reservation. A newer fill
can make the staged write ineligible to publish. A replacement that
cannot fit alongside the existing object and other reservations can
skip disk persistence. Generation and
invalidation fences prevent obsolete updates from being published in the
current process. Readers hold independent in-memory bytes during delivery.
The disk tier can miss under I/O saturation or storage errors, leaving
normal origin forwarding and the memory cache available. Invalidation uses
a separate bounded I/O budget. If it saturates, the disk tier stays
disabled until a cold restart.

A clean shutdown drains admitted disk work within the shutdown deadline,
then records the configuration identity and syncs the cache directory.
Startup validates the marker, file type, metadata, checksum,
age and quotas. A changed configuration or unclean shutdown starts cold.
This prevents reuse of stale data when a crash interrupts invalidation.
Unexpected or partial entries with Cauce object names are removed during
reconstruction. Disk cache configuration changes require restart.

The socket tests cover cold and warm disk access, memory eviction, disk
quota, corruption, mutation invalidation and interrupted-process recovery.
A 128 KiB Linux ARM64 tmpfs fixture verified actual ENOSPC, memory fallback,
partial-write cleanup and recovery after disk space returned. Milestone 10
repeated that check on a dedicated 16 MiB Darwin HFS+ image. Its socket
fixtures also checked one disk publication from eight same-key requests
and complete delivery of a restored 4 MiB body after the disk file was
evicted. Native performance and prolonged I/O stability remain release gates.
[Disk cache example](../examples/disk-cache.yaml)
[Fixture](../tests/http_disk_cache.py).
