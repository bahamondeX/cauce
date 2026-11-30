# Automatic certificate renewal

The Edge and Full builds support `proxy.acme` through instant-acme.
Supply the ACME directory URL, accepted terms, a private absolute state
directory and one or more lists of DNS names. Each list becomes one
certificate order. HTTP-01 requires a cleartext HTTP listener reachable
by the CA. The ordinary URL authority must match the authorized hostname.

Configure HTTPS and QUIC with a bootstrap certificate. Both use the same
live SNI resolver after issuance. Exact names take precedence over
single-label wildcard matches. For ties, configuration order selects
the first usable group. Manual certificates
provide fallback until issuance and after expiry. Existing transport
connections continue through certificate rotation. A custom directory CA
can be supplied for a private ACME server such as Pebble.

Account and certificate files are owner-only. Each update uses a
temporary private file, fsync and atomic rename. The manager acquires an
exclusive state-directory lock, verifies key and certificate consistency,
checks hostname coverage and tracks expiration. Recovery backs off after
failed renewal. The admin metrics endpoint exposes
`acme_next_expiration_timestamp_seconds`, and certificate publication
events report the group index and actual expiration.

The Pebble v2.9.0 fixture uses real HTTP-01 and a local DNS server. It
issues two overlapping certificates and verifies that configuration order
selects the first certificate for the common name. It rotates certificates
while an HTTPS connection stays open, verifies the active certificate on
QUIC and checks restart recovery.
The fixture also confirms that HTTPS serves the current certificate after
a failed renewal.
Public-CA interoperability remains open.

## DNS-01 with a local provider

Set `proxy.acme.dns01.provider` and `proxy.acme.dns01.resolver` to
explicit loopback socket addresses. All certificate groups then use
DNS-01. Wildcards use the leftmost label, as in `*.example.test`.
DNS-01 can run without a cleartext listener. Keep the provider and
resolver off untrusted network namespaces. The provider owns any
zone credentials and Cauce sends none.

The provider accepts `PUT /acme-dns/v1/leases/{lease_id}` with a JSON
object containing `owner`, `value`, `lease_id` and `lease_seconds`.
The owner is a fully qualified TXT name. Multiple leases can share
one owner and must coexist as separate TXT values. `DELETE` on the
same path with the same object removes only that lease. Both methods
are idempotent. A provider must expire each lease after its supplied
300-second lifetime, and a delayed PUT must never recreate a lease
after DELETE. This protects cleanup if Cauce loses a response or
terminates before it can contact the provider.

Cauce confirms the exact TXT value through the configured resolver
before notifying the CA. Provider calls have a two-second deadline,
propagation has a 30-second deadline, and each order has a
180-second deadline. Orders are processed one at a time. Cauce
cleans up leases after an order or graceful shutdown and retries
failed deletes before starting new orders. The Pebble DNS-01 fixture
tests an ambiguous provider failure, a wildcard and apex sharing
one owner name, and renewal under HTTPS and QUIC traffic.

[Local example](../examples/acme-local.yaml)
[Configuration fixture](../tests/acme_pebble.py)
[instant-acme](https://docs.rs/instant-acme/0.8.5/instant_acme/)
[Pebble](https://github.com/letsencrypt/pebble/tree/v2.9.0).
