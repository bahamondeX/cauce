# HTTP authentication

A route may combine ordered address decisions, Basic authentication, and a bodyless authorization subrequest. Satisfy defaults to all. With any, a successful configured provider can grant access. An address-policy miss abstains, and an explicit denial remains effective unless an eligible provider grants access. Legacy Cauce allowlists remain mandatory. Method scopes on ordered address rules apply before the authentication composition decision.

```yaml
http_policy:
  authentication:
    satisfy: all
    basic:
      realm: Operations
      users_file: /srv/cauce/private/users
    request:
      target: /authorize
      forward_headers: [authorization]
      set:
        authorization_status: status
        approved_subject: x-authorized-subject
```

Basic credentials are loaded into the configuration generation from a private regular file of at most 1 MiB. The file uses one `user:pbkdf2-sha256$iterations$salt$digest` record per line. Salt and digest use standard Base64. Verification uses ring PBKDF2-HMAC-SHA256, 100,000 to 600,000 iterations, a 16 to 64 byte salt and a 32 byte digest. Eight concurrent password checks are admitted on blocking workers. Reload installs a validated replacement credential snapshot. Credentials, password hashes and the contents of the forwarding header values are excluded from diagnostic output.

An authorization child admits any 2xx, propagates 401 with its WWW-Authenticate fields, denies 403, and maps other statuses or child failures to 500. Child request bodies are empty. Forwarded headers are explicitly allowlisted. Assignments read the child's status or selected custom response headers after authorization. They are unavailable to rewrite expressions and are scoped to the dispatch that produced them. Set `basic: false` or `request: false` to disable an inherited provider. An authorization endpoint under a common inherited policy can disable that policy explicitly.

The native credential format, explicit forwarding and bounded child execution are recorded compatibility differences. Cauce does not implement general NGINX auth_request_set expressions in this checkpoint. Cache configuration is rejected on routes with active authentication.

[Subrequest limits](SUBREQUESTS.md) [Configuration schema](../schemas/cauce.schema.json)


## Migrating Basic credentials

NGINX credential files can contain system crypt formats, Apache APR1
and RFC 2307-style records. Cauce accepts native PBKDF2 records. Hashes
cannot be converted without a plaintext password. On migration, require
a password reset, derive PBKDF2-HMAC-SHA256 from each replacement password
with a fresh random salt, and install the new private file atomically.
SIGHUP validates the entire replacement and preserves the previous
generation if a record is invalid.

For syntactically valid Basic attempts, known names use their stored
credential and unknown names use a synthetic credential. Verification
pads the total PBKDF2 iteration count to one above the largest work
factor in the file. This removes the configured iteration difference
as a username signal. Hash-table and system scheduling timings can
still vary. The same eight-slot worker quota applies.

Authorization `set_expression` compiles bounded interpolation over child
`$status`, `$upstream_status`, `$upstream_addr`, and approved
`$upstream_http_x_*` or `$sent_http_x_*` fields. It distinguishes raw origin
metadata from the final child response. Duplicate and non-printable
assignment fields fail closed. Client forwarding still requires an allowlist.
An internal transition recomputes authorization in the destination scope.
NGINX retains assigned values across some transitions and skips selected
child response filters that Cauce can apply. Those differences remain scoped.

The native PBKDF2 credential format and its migration restrictions remain in
effect. Access accepts `unix:` as an inapplicable selector on IP connections.
A typed Unix HTTP peer is a separate ingress dependency. The ordered access
policy supports a location `limit_except` list, including NGINX's GET
exemption for HEAD.
