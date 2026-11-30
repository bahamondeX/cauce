# Compatibility proof integrity

The Milestone 11 runner accepted the same Cauce executable under two revision labels. A module-level equivalence claim also entered the directive verifier with no registration ID. Both defects were reproduced before the change.

## Qualification and provenance

`nginx-compatibility.py qualify` starts from a clean Cauce checkout. It builds the Git archive of the requested commit in a fresh repository-local directory using locked dependencies and a selected Cargo feature profile. It verifies the pinned NGINX archive before extracting and building it. The output directory contains build logs, separate artifact manifests, raw observations and the final report. Each Cauce artifact records the commit, Git tree, source archive digest, lockfile digest, release flags and compiler identities. The NGINX artifact records the archive digest, configure and make commands, compiler and emitted `nginx -V` output.

Qualification generates both manifests itself and checks the executable digests before and after use. Caller-supplied binaries remain available for diagnostics. A matching imported manifest can identify a diagnostic run under a local trust model. Qualification accepts only a live execution from its own builder and has no saved-report import. This model trusts the local OS, compiler, cache and build dependencies. It provides no third-party attestation.

A run applies to the recorded commit, fixture, contract, profile, platform and reference build. A source, harness, configuration, reference or scope change requires a new run. Historical reports remain available as observations for their original scope. The inventory generator rejects manually promoted equivalence labels. A module has a separate contract and interaction test, with each of its source registrations accounted for by exact ID.

## Evidence and applicability

The verifier checks exact request and rejection identities, fixture order, stimulus, asserted fields, outcomes from both processes and clean process lifecycle. It normalizes header names to lowercase and preserves repeated values in order. Selected headers are compared as lists. Bodies are compared as exact bytes unless the contract explicitly excludes them. Dynamic listener ports remain in the generated configurations. Runtime resource snapshots are diagnostic.

HTTP core `internal` retains seven request comparisons and three rejection cases. The comparisons cover external entry denial, inherited denial, location rewrite entry, rewrite ordering and reload. Spoofed request headers are included in external entry denial. The contract records open obligations for `error_page`, terminal `try_files`, index, upstream `X-Accel-Redirect`, SSI, authorization and mirror subrequests. Its classification is partial.

Stream UDP cases use `wire_stream: udp` with ordered
`send_datagrams_base64` and `expected_datagrams_base64` lists.
A single send can expect multiple replies. Multiple sends each
expect one reply. Each receive produces one list element, including
a zero-length datagram.
`timeout_ms` bounds the entire exchange per engine. When a reply is
expected, a timeout or oversized reply fails the case. A timeout
after some replies records those replies and `timed_out: true`. For a
silence case, send one datagram and set `expected_datagrams_base64`
to an empty list and `silence_ms` to a positive window shorter than
the total budget. The receipt records the completed window. Any reply,
including an empty datagram, fails the silence comparison. A silence
case should include a separate working control for the same origin and
processes. Extra replies outside the exchange remain outside scope.

Stream TLS cases use `wire_stream: tls` with a fixture CA and server
name, an ordered ALPN offer, and a total socket deadline. A successful
TLS 1.3 case asserts the selected protocol or absence of selection
and the expected application bytes. A rejection case supplies a
nonempty offer and an empty application stimulus, and requires the peer alert
`no_application_protocol` during handshake and zero application
bytes. Certificate, transport and deadline errors fail observation.

SMTP cases use `wire_stream: smtp-starttls` with a fixture CA and
hostname. The bounded client checks the greeting, EHLO capability,
STARTTLS acceptance, TLS 1.3 on the same connection, and the
post-upgrade EHLO. The comparison records SMTP codes and presence
of STARTTLS. Authentication and message submission are outside this
wire contract. The `smtp-implicit-tls` case uses the same bounded
observer and begins verified TLS before reading the greeting. Its
first EHLO must omit STARTTLS.
