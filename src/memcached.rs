//! One bounded ASCII retrieval per exclusive upstream connection.
use crate::{
    application::Socket,
    body::{self, ProxyBody},
    config::{self, Limits},
    expression::{Expression, Phase, Program},
    identity::Peer,
    pool::{self, Generation, Pool},
    telemetry::{Attempt, Event},
    upstream_buffer::Quotas,
    upstream_policy::{SocketKeepalive, UpstreamPolicy},
};
use anyhow::{ensure, Result};
use bytes::Bytes;
use hyper::{header, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant as Clock},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    sync::OwnedSemaphorePermit,
    time::{timeout, timeout_at, Instant},
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Condition {
    Error,
    Timeout,
    InvalidResponse,
    NotFound,
    Off,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(transparent)]
struct ByteSize(#[serde(deserialize_with = "config::bytes")] u64);

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(transparent)]
struct Milliseconds(#[serde(deserialize_with = "config::milliseconds")] u64);

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(try_from = "String", into = "String")]
enum Bind {
    Off,
    Address(SocketAddr),
}

impl TryFrom<String> for Bind {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if text == "off" {
            return Ok(Self::Off);
        }
        text.parse::<SocketAddr>()
            .or_else(|_| text.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 0)))
            .map(Self::Address)
            .map_err(|_| "Memcached bind requires a literal IP or socket address, or off")
    }
}

impl From<Bind> for String {
    fn from(bind: Bind) -> Self {
        match bind {
            Bind::Off => "off".into(),
            Bind::Address(address) => address.to_string(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    bind: Option<Bind>,
    buffer_size: Option<ByteSize>,
    gzip_flag: Option<u32>,
    next_upstream: Option<Vec<Condition>>,
    next_upstream_timeout: Option<Milliseconds>,
    next_upstream_tries: Option<u8>,
    max_value_bytes: Option<ByteSize>,
}

impl Settings {
    pub(crate) fn inherit(local: Option<&Self>, parent: Option<&Self>) -> Option<Box<Self>> {
        let (Some(local), Some(parent)) = (local, parent) else {
            return local.or(parent).cloned().map(Box::new);
        };
        Some(Box::new(Self {
            bind: local.bind.or(parent.bind),
            buffer_size: local.buffer_size.or(parent.buffer_size),
            gzip_flag: local.gzip_flag.or(parent.gzip_flag),
            next_upstream: local
                .next_upstream
                .clone()
                .or_else(|| parent.next_upstream.clone()),
            next_upstream_timeout: local.next_upstream_timeout.or(parent.next_upstream_timeout),
            next_upstream_tries: local.next_upstream_tries.or(parent.next_upstream_tries),
            max_value_bytes: local.max_value_bytes.or(parent.max_value_bytes),
        }))
    }

    pub(crate) fn validate(&self, limits: &Limits) -> Result<()> {
        ensure!(
            self.buffer_size
                .is_none_or(|size| (16..=65_536).contains(&size.0)),
            "Memcached buffer_size must be 16 to 65536 bytes"
        );
        ensure!(
            self.max_value_bytes
                .is_none_or(
                    |size| (1..=limits.max_body_bytes.min(16 * 1024 * 1024)).contains(&size.0)
                ),
            "Memcached max_value_bytes exceeds its bounded value budget"
        );
        ensure!(
            self.next_upstream_timeout
                .is_none_or(|ms| ms.0 <= limits.request_ms)
                && self.next_upstream_tries.is_none_or(|tries| tries <= 16),
            "Memcached retry limits exceed the process time or 16 attempts"
        );
        ensure!(
            self.next_upstream.as_ref().is_none_or(|conditions| (1..=5)
                .contains(&conditions.len())
                && conditions
                    .iter()
                    .enumerate()
                    .all(|(index, condition)| !conditions[..index].contains(condition))),
            "Memcached next_upstream requires distinct conditions"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Route {
    pub(crate) key: Expression,
    policy: UpstreamPolicy,
    buffer_size: usize,
    max_value_bytes: usize,
    gzip_flag: u32,
    retry: Vec<Condition>,
    retry_timeout: Duration,
    tries: usize,
}

impl Route {
    pub(crate) fn compile(
        source: &str,
        program: &Program,
        settings: Option<&Settings>,
        mut policy: UpstreamPolicy,
        limits: &Limits,
    ) -> Result<Self> {
        let default = Settings::default();
        let settings = settings.unwrap_or(&default);
        settings.validate(limits)?;
        ensure!(
            policy.request_buffer.is_none() && policy.response_buffer.is_none(),
            "Memcached uses its own bounded protocol buffer"
        );
        policy.source_bind = settings.bind.and_then(|bind| match bind {
            Bind::Off => None,
            Bind::Address(addr) => Some(addr),
        });
        if policy.socket_keepalive == SocketKeepalive::Native {
            policy.socket_keepalive = SocketKeepalive::Off;
        }
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let buffer_size = settings.buffer_size.map_or(
            usize::try_from(page_size).unwrap_or(4096).clamp(16, 65_536),
            |size| size.0 as usize,
        );
        Ok(Self {
            key: program.compile(source, Phase::Request)?,
            policy,
            buffer_size,
            max_value_bytes: settings
                .max_value_bytes
                .map_or(limits.max_body_bytes.min(1024 * 1024), |size| size.0)
                as usize,
            gzip_flag: settings.gzip_flag.unwrap_or_default(),
            retry: settings
                .next_upstream
                .clone()
                .unwrap_or_else(|| vec![Condition::Error, Condition::Timeout]),
            retry_timeout: Duration::from_millis(
                settings.next_upstream_timeout.map_or(0, |ms| ms.0),
            ),
            tries: settings
                .next_upstream_tries
                .filter(|tries| *tries != 0)
                .map_or(16, usize::from),
        })
    }

    pub(crate) fn binds(&self) -> bool {
        self.policy.source_bind.is_some()
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Failure {
    InvalidResponse,
    Transport,
    Timeout,
    Capacity,
    NoEndpoint,
}

impl Failure {
    pub(crate) fn response(self) -> (StatusCode, &'static str) {
        match self {
            Self::InvalidResponse => (StatusCode::BAD_GATEWAY, "memcached_invalid_response"),
            Self::Transport => (StatusCode::BAD_GATEWAY, "memcached_transport_error"),
            Self::Timeout => (StatusCode::GATEWAY_TIMEOUT, "memcached_timeout"),
            Self::Capacity => (StatusCode::SERVICE_UNAVAILABLE, "memcached_capacity"),
            Self::NoEndpoint => (
                StatusCode::SERVICE_UNAVAILABLE,
                "memcached_no_healthy_upstream",
            ),
        }
    }

    fn condition(self) -> Option<Condition> {
        match self {
            Self::InvalidResponse => Some(Condition::InvalidResponse),
            Self::Transport => Some(Condition::Error),
            Self::Timeout => Some(Condition::Timeout),
            Self::Capacity | Self::NoEndpoint => None,
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut => Self::Timeout,
            io::ErrorKind::UnexpectedEof => Self::InvalidResponse,
            _ => Self::Transport,
        }
    }
}

pub(crate) struct Key {
    command: [u8; 256],
    end: usize,
}

impl Key {
    pub(crate) fn new(value: &[u8]) -> Option<Self> {
        if !(1..=250).contains(&value.len()) {
            return None;
        }
        const HEX: &[u8] = b"0123456789ABCDEF";
        let mut command = [0; 256];
        command[..4].copy_from_slice(b"get ");
        let mut end = 4;
        for &byte in value {
            if byte <= b' ' || byte == b'%' || byte == 0x7f {
                command.get_mut(end..end + 3)?.copy_from_slice(&[
                    b'%',
                    HEX[(byte >> 4) as usize],
                    HEX[(byte & 15) as usize],
                ]);
                end += 3;
            } else {
                *command.get_mut(end)? = byte;
                end += 1;
            }
        }
        command.get_mut(end..end + 2)?.copy_from_slice(b"\r\n");
        Some(Self { command, end })
    }

    fn name(&self) -> &[u8] {
        &self.command[4..self.end]
    }
}

struct Value {
    data: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Value {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

pub(crate) enum Reply {
    Miss,
    Hit { value: Bytes, gzip: bool },
}

impl Reply {
    pub(crate) fn response(
        self,
        method: &Method,
        media: Option<&header::HeaderValue>,
    ) -> Response<ProxyBody> {
        let Self::Hit { value, gzip } = self else {
            let mut response = Response::new(body::full(""));
            *response.status_mut() = StatusCode::NOT_FOUND;
            return response;
        };
        let length = value.len();
        let mut response = Response::new(if method == Method::HEAD {
            body::full("")
        } else {
            body::full(value)
        });
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, length.into());
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            media
                .cloned()
                .unwrap_or_else(|| header::HeaderValue::from_static("text/plain")),
        );
        if gzip {
            response.headers_mut().insert(
                header::CONTENT_ENCODING,
                header::HeaderValue::from_static("gzip"),
            );
        }
        response
    }
}

fn decimal(field: &[u8]) -> Option<u32> {
    if field.is_empty() || field.len() > 10 {
        return None;
    }
    field.iter().try_fold(0u32, |value, &byte| {
        if !byte.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))
    })
}

async fn read_exact(
    wire: &mut BufReader<&mut Socket>,
    mut output: &mut [u8],
    idle: Duration,
) -> Result<(), Failure> {
    while !output.is_empty() {
        let amount = timeout(idle, wire.read(output))
            .await
            .map_err(|_| Failure::Timeout)??;
        if amount == 0 {
            return Err(Failure::InvalidResponse);
        }
        output = &mut output[amount..];
    }
    Ok(())
}

async fn exchange(
    io: &mut Socket,
    key: &Key,
    profile: &Route,
    quotas: &Quotas,
    header_deadline: Instant,
    timing: &mut Option<(Clock, Option<f64>)>,
) -> Result<Reply, Failure> {
    let _headers = quotas
        .reserve_memory((profile.buffer_size * 2) as u32)
        .ok_or(Failure::Capacity)?;
    let mut command = &key.command[..key.end + 2];
    while !command.is_empty() {
        let sent = timeout(profile.policy.write_idle, io.write(command))
            .await
            .map_err(|_| Failure::Timeout)??;
        if sent == 0 {
            return Err(Failure::Transport);
        }
        command = &command[sent..];
    }
    let idle = profile.policy.read_idle;
    let mut wire = BufReader::with_capacity(profile.buffer_size, io);
    let mut line = Vec::with_capacity(profile.buffer_size);
    loop {
        let next = timeout_at(header_deadline.min(Instant::now() + idle), wire.fill_buf())
            .await
            .map_err(|_| Failure::Timeout)??;
        if next.is_empty() {
            return Err(if line.is_empty() {
                Failure::Transport
            } else {
                Failure::InvalidResponse
            });
        }
        let end = next
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|index| index + 1);
        let count = end.unwrap_or(next.len());
        if count > profile.buffer_size - line.len() {
            return Err(Failure::InvalidResponse);
        }
        line.extend_from_slice(&next[..count]);
        wire.consume(count);
        if end.is_some() {
            break;
        }
    }
    if let Some((started, headers_ms)) = timing {
        *headers_ms = Some(pool::ms(*started));
    }
    if line == b"END\r\n" && wire.buffer().is_empty() {
        return Ok(Reply::Miss);
    }
    let line = line.strip_suffix(b"\r\n").ok_or(Failure::InvalidResponse)?;
    let mut fields = line.split(|byte| *byte == b' ');
    if fields.next() != Some(b"VALUE") || fields.next() != Some(key.name()) {
        return Err(Failure::InvalidResponse);
    }
    let flags = fields
        .next()
        .and_then(decimal)
        .ok_or(Failure::InvalidResponse)?;
    let len = fields
        .next()
        .and_then(decimal)
        .filter(|len| *len as usize <= profile.max_value_bytes)
        .ok_or(Failure::InvalidResponse)?;
    if fields.next().is_some() {
        return Err(Failure::InvalidResponse);
    }
    let permit = quotas.reserve_memory(len).ok_or(Failure::Capacity)?;
    let mut data = vec![0u8; len as usize];
    read_exact(&mut wire, &mut data, idle).await?;
    let mut tail = [0u8; 7];
    read_exact(&mut wire, &mut tail, idle).await?;
    if &tail != b"\r\nEND\r\n" || !wire.buffer().is_empty() {
        return Err(Failure::InvalidResponse);
    }
    Ok(Reply::Hit {
        value: Bytes::from_owner(Value {
            data,
            _permit: permit,
        }),
        gzip: flags & profile.gzip_flag != 0,
    })
}

pub(crate) struct Retrieval<'a> {
    pub pool: &'a Arc<Pool>,
    pub generation: &'a Arc<Generation>,
    pub route: &'a config::Route,
    pub quotas: &'a Quotas,
    pub client: Peer,
    pub deadline: Instant,
}

impl Retrieval<'_> {
    pub(crate) async fn get(
        self,
        profile: &Route,
        key: &Key,
        event: &mut Option<Event>,
    ) -> Result<Reply, Failure> {
        let started = Instant::now();
        let mut tried = Vec::new();
        let mut result = Err(Failure::NoEndpoint);
        for number in 1..=profile.tries {
            let Some(endpoint) = self
                .generation
                .select_untried(self.route, self.client, &tried)
            else {
                break;
            };
            let mut attempt = None;
            if let Some(event) = event {
                event.upstream_id = Some(endpoint.config.id.clone());
            }
            let acquisition = timeout_at(
                self.deadline,
                self.pool.acquire_with(
                    self.generation.clone(),
                    endpoint.clone(),
                    event.is_some(),
                    &profile.policy,
                ),
            )
            .await;
            result = match acquisition {
                Ok(Ok((mut lease, telemetry))) => {
                    attempt = telemetry;
                    let header_deadline = profile
                        .policy
                        .header_deadline(Instant::now(), self.deadline);
                    let mut timing = attempt.as_ref().map(|_| (Clock::now(), None));
                    let outcome = timeout_at(
                        self.deadline,
                        exchange(
                            lease.memcached_socket(),
                            key,
                            profile,
                            self.quotas,
                            header_deadline,
                            &mut timing,
                        ),
                    )
                    .await
                    .unwrap_or(Err(Failure::Timeout));
                    if let Some(attempt) = &mut attempt {
                        attempt.headers_ms = timing.and_then(|(_, headers_ms)| headers_ms);
                    }
                    lease.health_result(outcome.is_ok());
                    lease.close_memcached();
                    outcome
                }
                Ok(Err(error)) if pool::is_connect_failure(&error) => {
                    if error.to_string().ends_with("_timeout") {
                        Err(Failure::Timeout)
                    } else {
                        Err(Failure::Transport)
                    }
                }
                Ok(Err(_)) => Err(Failure::Capacity),
                Err(_) => Err(Failure::Timeout),
            };
            let condition = match result {
                Ok(Reply::Hit { .. }) => None,
                Ok(Reply::Miss) => Some(Condition::NotFound),
                Err(failure) => failure.condition(),
            };
            if let Some(event) = event {
                let outcome = match result {
                    Ok(Reply::Hit { .. }) => "memcached_hit",
                    Ok(Reply::Miss) => "memcached_miss",
                    Err(failure) => failure.response().1,
                };
                let mut attempt = attempt.unwrap_or(Attempt {
                    number: 0,
                    outcome,
                    connection_id: None,
                    reused: None,
                    pool_wait_ms: None,
                    connect_gate_ms: None,
                    dns_ms: None,
                    tcp_ms: None,
                    tls_ms: None,
                    headers_ms: None,
                });
                attempt.number = number as u32;
                attempt.outcome = outcome;
                event.attempts.push(attempt);
            }
            let now = Instant::now();
            if profile.retry.contains(&Condition::Off)
                || !condition.is_some_and(|value| profile.retry.contains(&value))
                || now >= self.deadline
                || (!profile.retry_timeout.is_zero() && now - started >= profile.retry_timeout)
            {
                break;
            }
            tried.push(endpoint);
        }
        result
    }
}
