# Listener lifecycle

HTTP and QUIC retain the original bound sockets across SIGHUP. Reload
prepares routes, upstream TLS, HTTP listener certificates and QUIC
configuration before publishing. Established connections retain their
transport state.

On Unix systems, `proxy.unix_listeners` accepts up to sixteen entries.
Each entry names an absolute normalized `path` and an optional numeric
`mode`. Mode defaults to octal `0600` (decimal 384). The following YAML
uses octal `0660` (decimal 432).

```yaml
proxy:
  unix_listeners:
    - path: /run/cauce/http.sock
      mode: 432
```

Create the parent directory before starting Cauce. The directory and its
ancestors must be owned by root or the gateway user and have no group or
other write permission. Use a dedicated directory with access granted
only to trusted operators. The gateway binds privately, applies the
requested mode and publishes the socket only if the path is vacant. The
filesystem must allow socket hard links. A socket left by an unclean
shutdown requires operator cleanup. Restart to change a Unix path or mode.
Reload validates retained socket ownership, permissions and inode.
Shutdown removes the gateway's socket and drains admitted requests.

Unix ingress uses the existing cleartext HTTP parser, timeouts and
admission limits. Unix clients share a socket-peer admission bucket.
`$remote_addr` and `$socket_peer` identify those clients as `unix:`.
Forwarded IP headers supplied by Unix clients do not establish trust.
`allow unix:` and `deny unix:` participate in first-match access ordering.
IP-only route allowlists continue to require a resolved IP address.

Stream TCP, TLS passthrough, UDP and mail retain their listener tasks and
sockets across policy changes. SIGHUP loads and verifies all candidate
certificates, compiles upstream groups and mail backends, and binds
non-overlapping additions before publishing one Stream and mail policy
snapshot. Invalid credentials or a bind conflict reject the whole
candidate. New sessions use the published snapshot. Existing TCP and
mail sessions retain their policy, including TLS state.

A retained UDP socket keeps the admitted policy for each existing peer
until idle or the session deadline. New peers use the published policy.
TCP and UDP admission count existing sessions against the current
listener limit, including per-IP limits. The Stream process buffer
budget covers sessions from both current and retired policies.

Removal stops admitting new TCP and mail connections. Established TCP
and authenticated mail sessions drain with their existing deadlines.
Removed UDP listeners admit no new association and continue serving
existing peers until idle or the session deadline. Cauce permits at most
one draining listener topology during reconfiguration. SIGTERM stops
admission and drains within the configured global shutdown deadline.

Changing a retained socket's reuse-port setting or switching its
ownership between Stream and mail requires restart. HTTP and QUIC
listener topology, process limits and disk-cache configurations also
require restart.

[Stream TLS settings](TCP-PROXY.md#stream-tls)
[Reload configuration](CONFIGURATION.md#reload)
[Stream rotation fixture](../tests/listener_reload.py)
[Mail fixture](../tests/mail/test_mail.py).
