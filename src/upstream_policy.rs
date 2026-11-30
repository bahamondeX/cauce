//! Compiled upstream budgets. Protocol adapters retain wire framing and ownership.
use crate::config::Limits;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(transparent)]
struct Milliseconds(#[serde(deserialize_with = "crate::config::milliseconds")] u64);

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(transparent)]
struct Bytes(#[serde(deserialize_with = "crate::config::bytes")] u64);

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadIdleMode {
    #[default]
    Native,
    #[serde(rename = "nginx_1_30_8")]
    Nginx1308,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheRevalidation {
    Native,
    On,
    Off,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", try_from = "String")]
pub(crate) enum SocketKeepalive {
    #[default]
    Native,
    On,
    Off,
}

impl TryFrom<String> for SocketKeepalive {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.eq_ignore_ascii_case("on") {
            Ok(Self::On)
        } else if value.eq_ignore_ascii_case("off") {
            Ok(Self::Off)
        } else if value == "native" {
            Ok(Self::Native)
        } else {
            Err("socket_keepalive requires on, off, or native")
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct DeclaredUpstreamPolicy {
    response_headers_ms: Option<Milliseconds>,
    acquire_ms: Option<Milliseconds>,
    dns_ms: Option<Milliseconds>,
    connect_ms: Option<Milliseconds>,
    tls_handshake_ms: Option<Milliseconds>,
    request_ms: Option<Milliseconds>,
    read_idle_ms: Option<Milliseconds>,
    read_idle_mode: Option<ReadIdleMode>,
    socket_keepalive: Option<SocketKeepalive>,
    http1_wire_idle: Option<bool>,
    write_idle_ms: Option<Milliseconds>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_revalidate: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    application_header_bytes: Option<Bytes>,
    request_buffer: Option<crate::upstream_buffer::Buffering>,
    response_buffer: Option<crate::upstream_buffer::Buffering>,
}

impl DeclaredUpstreamPolicy {
    pub(crate) fn buffers_request(self) -> bool {
        matches!(
            self.request_buffer,
            Some(crate::upstream_buffer::Buffering::Buffered { .. })
        )
    }

    pub(crate) fn inherit(self, parent: Self) -> Self {
        Self {
            response_headers_ms: self.response_headers_ms.or(parent.response_headers_ms),
            acquire_ms: self.acquire_ms.or(parent.acquire_ms),
            dns_ms: self.dns_ms.or(parent.dns_ms),
            connect_ms: self.connect_ms.or(parent.connect_ms),
            tls_handshake_ms: self.tls_handshake_ms.or(parent.tls_handshake_ms),
            request_ms: self.request_ms.or(parent.request_ms),
            read_idle_ms: self.read_idle_ms.or(parent.read_idle_ms),
            read_idle_mode: self.read_idle_mode.or(parent.read_idle_mode),
            socket_keepalive: self.socket_keepalive.or(parent.socket_keepalive),
            http1_wire_idle: self.http1_wire_idle.or(parent.http1_wire_idle),
            write_idle_ms: self.write_idle_ms.or(parent.write_idle_ms),
            cache_revalidate: self.cache_revalidate.or(parent.cache_revalidate),
            application_header_bytes: self
                .application_header_bytes
                .or(parent.application_header_bytes),
            request_buffer: self.request_buffer.or(parent.request_buffer),
            response_buffer: self.response_buffer.or(parent.response_buffer),
        }
    }

    pub(crate) fn compile(self, limits: &Limits) -> anyhow::Result<UpstreamPolicy> {
        let duration = |value: Option<Milliseconds>, ceiling, name| {
            let value = value.map_or(ceiling, |value| value.0);
            anyhow::ensure!(
                (1..=ceiling).contains(&value),
                "upstream {name} must fit the process limit"
            );
            Ok(Duration::from_millis(value))
        };
        let read_idle_mode = self.read_idle_mode.unwrap_or_default();
        let read_idle = self.read_idle_ms.or_else(|| {
            (read_idle_mode == ReadIdleMode::Nginx1308).then_some(Milliseconds(60_000))
        });
        let application_header_bytes = self
            .application_header_bytes
            .map(|bytes| {
                anyhow::ensure!(
                    (256..=limits.max_header_bytes as u64).contains(&bytes.0),
                    "application_header_bytes must fit the process header limit"
                );
                Ok(bytes.0 as usize)
            })
            .transpose()?;
        Ok(UpstreamPolicy {
            headers: duration(
                self.response_headers_ms,
                limits.headers_ms,
                "response_headers_ms",
            )?,
            acquire: duration(self.acquire_ms, limits.acquire_ms, "acquire_ms")?,
            dns: duration(self.dns_ms, limits.connect_ms, "dns_ms")?,
            connect: duration(self.connect_ms, limits.connect_ms, "connect_ms")?,
            tls: duration(
                self.tls_handshake_ms,
                limits.tls_handshake_ms,
                "tls_handshake_ms",
            )?,
            request: duration(self.request_ms, limits.request_ms, "request_ms")?,
            read_idle: duration(read_idle, limits.stream_idle_ms, "read_idle_ms")?,
            read_idle_mode,
            write_idle: duration(self.write_idle_ms, limits.stream_idle_ms, "write_idle_ms")?,
            cache_revalidation: match self.cache_revalidate {
                Some(true) => CacheRevalidation::On,
                Some(false) => CacheRevalidation::Off,
                None => CacheRevalidation::Native,
            },
            request_buffer: self
                .request_buffer
                .map(|b| b.compile(limits.max_body_bytes))
                .transpose()?
                .flatten(),
            response_buffer: self
                .response_buffer
                .map(|b| b.compile_response(limits.max_body_bytes))
                .transpose()?
                .flatten(),
            wire_read_idle: self.read_idle_ms.is_some(),
            wire_write_idle: self.write_idle_ms.is_some(),
            explicit_dns: self.dns_ms.is_some(),
            socket_keepalive: self.socket_keepalive.unwrap_or_default(),
            source_bind: None,
            application_header_bytes,
            lab_fast: false,
            http1_wire_idle: self.http1_wire_idle.unwrap_or_default(),
        })
    }
}

/// Effective upstream policy with all quantities resolved and checked once.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct UpstreamPolicy {
    pub headers: Duration,
    pub acquire: Duration,
    pub dns: Duration,
    pub connect: Duration,
    pub tls: Duration,
    pub request: Duration,
    pub read_idle: Duration,
    pub read_idle_mode: ReadIdleMode,
    pub write_idle: Duration,
    pub cache_revalidation: CacheRevalidation,
    pub wire_read_idle: bool,
    pub wire_write_idle: bool,
    pub explicit_dns: bool,
    pub socket_keepalive: SocketKeepalive,
    pub source_bind: Option<std::net::SocketAddr>,
    pub application_header_bytes: Option<usize>,
    pub lab_fast: bool,
    pub http1_wire_idle: bool,
    pub request_buffer: Option<crate::upstream_buffer::Buffer>,
    pub response_buffer: Option<crate::upstream_buffer::ResponseBuffer>,
}

impl UpstreamPolicy {
    pub(crate) fn defaults(limits: &Limits) -> Self {
        DeclaredUpstreamPolicy::default()
            .compile(limits)
            .expect("validated process limits")
    }

    pub(crate) fn header_deadline(self, start: Instant, outer: Instant) -> Instant {
        outer.min(start + self.headers)
    }
}

#[derive(Debug)]
struct IdleTimeout(&'static str);

impl std::fmt::Display for IdleTimeout {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for IdleTimeout {}

pub(crate) fn idle_error(reason: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, IdleTimeout(reason))
}

pub(crate) fn io_timeout(error: &anyhow::Error) -> Option<&'static str> {
    error.chain().find_map(|cause| {
        cause
            .downcast_ref::<std::io::Error>()?
            .get_ref()?
            .downcast_ref::<IdleTimeout>()
            .map(|error| error.0)
    })
}
