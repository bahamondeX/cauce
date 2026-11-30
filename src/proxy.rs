use crate::{
    body::{self, Completion, ProxyBody},
    config::{Limits, Route, UpstreamProtocol},
    diagnostics,
    identity::Peer,
    pool::{ms, Endpoint, Generation, Pool},
    telemetry::{self, Attempt, Event, Logger},
};
use hyper::{
    body::{Body, Bytes, Incoming},
    header::{
        HeaderMap, HeaderName, HeaderValue, CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING,
    },
    Request, Response, StatusCode,
};
use std::{
    borrow::Cow,
    collections::HashMap,
    convert::Infallible,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub struct State {
    pub(crate) subrequests: Arc<Semaphore>,
    pub(crate) subrequest_captures: Arc<Semaphore>,
    pub(crate) mirrors: crate::subrequest::Background,
    pub(crate) password_checks: Arc<Semaphore>,
    pub(crate) upstream_buffers: crate::upstream_buffer::Quotas,
    pub(crate) rate_zones: HashMap<String, Arc<crate::admission::Zone>>,
    pub(crate) peers: Option<Arc<crate::admission::PeerGate>>,
    pub generation: RwLock<Arc<Generation>>,
    pub pool: Arc<Pool>,
    pub(crate) revalidators: Arc<Semaphore>,
    #[cfg(feature = "acme")]
    pub(crate) acme: Option<Arc<crate::acme::Runtime>>,
    pub logger: Logger,
    pub requests: Arc<Semaphore>,
    pub clients: Arc<Semaphore>,
    pub ready: AtomicBool,
    pub instance_id: String,
    pub admin_token: Option<String>,
    pub tunnels: crate::websocket::Tunnels,
}
fn reply(status: StatusCode, reason: &'static str) -> Response<ProxyBody> {
    let mut r = Response::new(body::full(reason));
    *r.status_mut() = status;
    r
}
const HOP_HEADERS: [HeaderName; 7] = [
    CONNECTION,
    HeaderName::from_static("keep-alive"),
    hyper::header::PROXY_AUTHENTICATE,
    hyper::header::PROXY_AUTHORIZATION,
    TRANSFER_ENCODING,
    hyper::header::UPGRADE,
    HeaderName::from_static("proxy-connection"),
];
const X_ACCEL_REDIRECT: HeaderName = HeaderName::from_static("x-accel-redirect");

fn strip_upstream_controls(headers: &mut HeaderMap) {
    for name in [
        X_ACCEL_REDIRECT,
        HeaderName::from_static("x-accel-buffering"),
        HeaderName::from_static("x-accel-limit-rate"),
        HeaderName::from_static("x-accel-expires"),
        HeaderName::from_static("x-accel-charset"),
    ] {
        headers.remove(name);
    }
}

const TE: HeaderName = hyper::header::TE;
const CONTENT_TYPE: HeaderName = hyper::header::CONTENT_TYPE;
const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

fn new_request_id() -> HeaderValue {
    let mut buffer = uuid::Uuid::encode_buffer();
    let value = uuid::Uuid::new_v4().hyphenated().encode_lower(&mut buffer);
    HeaderValue::from_str(value).expect("UUID is a valid header value")
}

fn child_request_id(parent: &str, sequence: usize) -> HeaderValue {
    HeaderValue::from_maybe_shared(Bytes::from(format!("{parent}.{sequence}")))
        .expect("child request ID is a valid header value")
}

pub(crate) fn headers_exceed_limits(headers: &HeaderMap, limits: &Limits) -> bool {
    headers.len() > limits.max_headers
        || headers
            .iter()
            .map(|(key, value)| key.as_str().len() + value.len() + 4)
            .sum::<usize>()
            > limits.max_header_bytes
}

pub(crate) fn strip_hop(headers: &mut HeaderMap) {
    let named: Vec<_> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|v| HeaderName::from_bytes(v.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in &HOP_HEADERS {
        headers.remove(name);
    }
    // TE is the sole connection-specific field permitted by HTTP/2, and only
    // with the trailers value. Retain it for gRPC and HTTP/1 trailer forwarding.
    if headers.get_all(&TE).iter().count() != 1
        || !headers
            .get(&TE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"))
    {
        headers.remove(&TE);
    }
}
fn grpc_request(headers: &HeaderMap) -> bool {
    headers
        .get(&CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|s| {
            let s = s.split(';').next().unwrap_or("").trim();
            s == "application/grpc" || s.starts_with("application/grpc+")
        })
}
fn grpc_timeout(value: &str) -> Option<Duration> {
    if !(2..=9).contains(&value.len()) || !value.is_ascii() {
        return None;
    }
    let (digits, unit) = value.split_at(value.len() - 1);
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    Some(match unit {
        "H" => Duration::from_secs(n.checked_mul(3600)?),
        "M" => Duration::from_secs(n.checked_mul(60)?),
        "S" => Duration::from_secs(n),
        "m" => Duration::from_millis(n),
        "u" => Duration::from_micros(n),
        "n" => Duration::from_nanos(n),
        _ => return None,
    })
}
fn remaining_grpc_timeout(duration: Duration) -> String {
    // Round up to avoid shortening a caller's deadline through unit conversion.
    let nanos = duration.as_nanos();
    for (unit, size) in [
        ("n", 1),
        ("u", 1000),
        ("m", 1_000_000),
        ("S", 1_000_000_000),
        ("M", 60_000_000_000),
        ("H", 3_600_000_000_000),
    ] {
        let value = nanos.div_ceil(size);
        if value <= 99_999_999 {
            return format!("{value}{unit}");
        }
    }
    "99999999H".into()
}
pub(crate) fn invalid_framing(headers: &HeaderMap) -> bool {
    (headers.contains_key(CONTENT_LENGTH) && headers.contains_key(TRANSFER_ENCODING))
        || headers.get_all(CONTENT_LENGTH).iter().count() > 1
        || headers.get_all(TRANSFER_ENCODING).iter().count() > 1
        || headers
            .get(TRANSFER_ENCODING)
            .is_some_and(|v| v.as_bytes() != b"chunked")
        || headers.get_all(CONNECTION).iter().any(|v| {
            v.to_str().is_err()
                || v.to_str().unwrap().split(',').any(|x| {
                    ["host", "content-length", "transfer-encoding"]
                        .contains(&x.trim().to_ascii_lowercase().as_str())
                })
        })
}
pub(crate) fn normal_path(path: &str) -> bool {
    // Routing rejects ambiguous encodings rather than guessing backend normalization.
    if path.contains(['\\', '#']) || path.contains("//") {
        return false;
    }
    if path.split('%').skip(1).any(|encoded| {
        let Some([high, low]) = encoded.as_bytes().get(..2) else {
            return false;
        };
        matches!(
            (*high, low.to_ascii_lowercase()),
            (b'2', b'f' | b'e' | b'5') | (b'5', b'c') | (b'0', b'0' | b'a' | b'd')
        )
    }) {
        return false;
    }
    !path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
}
fn log_rejection(
    state: &State,
    event: Option<Event>,
    started: Instant,
    status: StatusCode,
    reason: &'static str,
) {
    state
        .logger
        .metrics
        .rejected
        .fetch_add(1, Ordering::Relaxed);
    if let Some(mut event) = event {
        event.status = status.as_u16();
        event.duration_ms = ms(started);
        event.outcome = "rejected";
        event.error_direction = Some(if reason == "headers_timeout" {
            "upstream_or_downstream"
        } else if reason.starts_with("request_body_") {
            "downstream"
        } else if status == StatusCode::BAD_GATEWAY || status == StatusCode::GATEWAY_TIMEOUT {
            "upstream"
        } else {
            "proxy"
        });
        event.error_category = Some(if status == StatusCode::SERVICE_UNAVAILABLE {
            "capacity"
        } else {
            "request_or_transport"
        });
        event.error_phase = Some(reason);
        event.reason = Some(reason);
        state.logger.emit(event);
    }
}
fn record_error(
    state: &State,
    request_id: &HeaderValue,
    event: Option<Event>,
    started: Instant,
    status: StatusCode,
    reason: &'static str,
) -> Response<ProxyBody> {
    log_rejection(state, event, started, status, reason);
    let mut response = reply(status, reason);
    response
        .headers_mut()
        .insert(X_REQUEST_ID, request_id.clone());
    response
}
fn record_grpc_deadline(
    state: &State,
    request_id: &HeaderValue,
    event: Option<Event>,
    started: Instant,
) -> Response<ProxyBody> {
    // A trailers-only gRPC response carries status in the initial HEADERS with
    // END_STREAM, and must use HTTP 200 rather than an HTTP gateway error.
    let mut response = record_error(
        state,
        request_id,
        event,
        started,
        StatusCode::OK,
        "request_deadline",
    );
    *response.body_mut() = body::full("");
    *response.version_mut() = hyper::Version::HTTP_2;
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("application/grpc"));
    response
        .headers_mut()
        .insert("grpc-status", HeaderValue::from_static("4"));
    response.headers_mut().insert(
        "grpc-message",
        HeaderValue::from_static("proxy deadline exceeded"),
    );
    response
}
enum OriginBody {
    Http(Incoming),
    Fast(crate::fast_upstream::FastBody),
    Application(crate::application::ResponseBody),
    Buffered(crate::upstream_buffer::Replay),
    Progressive(crate::upstream_buffer::ProgressiveBody),
}

impl OriginBody {
    fn into_pipe(self) -> ProxyBody {
        use http_body_util::BodyExt;
        match self {
            Self::Fast(body) => body
                .map_err(|e| -> body::BoxError { Box::new(e) })
                .boxed_unsync(),
            Self::Http(body) => body
                .map_err(|error| -> body::BoxError { Box::new(error) })
                .boxed_unsync(),
            Self::Application(body) => body
                .map_err(|error| -> body::BoxError { Box::new(error) })
                .boxed_unsync(),
            Self::Buffered(_) | Self::Progressive(_) => unreachable!("response buffered once"),
        }
    }
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Fast(body) => body.is_end_stream(),
            Self::Http(body) => body.is_end_stream(),
            Self::Application(body) => body.is_end_stream(),
            Self::Buffered(body) => body.len == 0,
            Self::Progressive(body) => body.is_end_stream(),
        }
    }
}

struct OriginHeaders {
    forward_chain: Option<HeaderValue>,
    secure: bool,
    trace: Option<HeaderValue>,
    request_id: HeaderValue,
}

fn use_origin_form(uri: &mut hyper::Uri) {
    if uri.scheme().is_some() || uri.authority().is_some() || uri.path_and_query().is_none() {
        let path = uri
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| hyper::http::uri::PathAndQuery::from_static("/"));
        *uri = path.into();
    }
}

impl OriginHeaders {
    fn apply<B>(self, request: &mut Request<B>, endpoint: &Endpoint) {
        let upstream_h2 = endpoint.config.protocol == UpstreamProtocol::Http2;
        if upstream_h2 {
            let path = request
                .uri()
                .path_and_query()
                .map_or("/", |value| value.as_str());
            let uri = format!(
                "{}://{}{}",
                if endpoint.config.tls.is_some() {
                    "https"
                } else {
                    "http"
                },
                endpoint.config.host,
                path
            );
            *request.uri_mut() = uri.parse().expect("validated authority and request path");
        } else {
            use_origin_form(request.uri_mut());
        }
        *request.version_mut() = if upstream_h2 {
            hyper::Version::HTTP_2
        } else {
            hyper::Version::HTTP_11
        };
        let headers = request.headers_mut();
        strip_upstream_controls(headers);
        strip_hop(headers);
        let forwarded: Vec<_> = headers
            .keys()
            .filter(|key| key.as_str() == "forwarded" || key.as_str().starts_with("x-forwarded-"))
            .cloned()
            .collect();
        for key in forwarded {
            headers.remove(key);
        }
        headers.remove("traceparent");
        headers.remove("tracestate");
        if let Some(trace) = self.trace {
            headers.insert("traceparent", trace);
        }
        headers.insert(HOST, endpoint.host.clone());
        headers.remove("x-real-ip");
        if let Some(chain) = self.forward_chain {
            headers.insert(X_FORWARDED_FOR, chain);
        }
        headers.insert(
            X_FORWARDED_PROTO,
            HeaderValue::from_static(if self.secure { "https" } else { "http" }),
        );
        headers.insert(X_REQUEST_ID, self.request_id);
    }
}

struct Revalidation {
    request: Request<ProxyBody>,
    origin_headers: OriginHeaders,
    client: Peer,
    route_id: String,
    fill: Box<crate::cache::Fill>,
}

impl Revalidation {
    fn start(self, state: Arc<State>, generation: Arc<Generation>) {
        let Ok(permit) = state.revalidators.clone().try_acquire_owned() else {
            return;
        };
        let mut retirement = self.fill.retirement();
        if *retirement.borrow_and_update() || !state.ready.load(Ordering::Acquire) {
            return;
        }
        let deadline = tokio::time::Instant::now() + self.fill.background_deadline();
        state
            .logger
            .metrics
            .cache_background_started
            .fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _permit = permit;
            let success = tokio::select! {
                biased;
                _ = retirement.changed() => false,
                result = tokio::time::timeout_at(deadline, self.run(&state.pool, &generation, deadline)) =>
                    result.is_ok_and(|result| result.unwrap_or(false)),
            };
            if !success {
                state
                    .logger
                    .metrics
                    .cache_background_failed
                    .fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    async fn run(
        self,
        pool: &Arc<Pool>,
        generation: &Arc<Generation>,
        deadline: tokio::time::Instant,
    ) -> anyhow::Result<bool> {
        let Self {
            mut request,
            origin_headers,
            client,
            route_id,
            fill,
        } = self;
        let route: &Route = generation
            .config
            .routes
            .iter()
            .find(|route| route.id == route_id)
            .expect("same request generation");
        let Some(endpoint) = generation.select(route, client) else {
            return Ok(false);
        };
        let mut authority = request
            .uri()
            .authority()
            .cloned()
            .or_else(|| request.headers().get(HOST)?.to_str().ok()?.parse().ok());
        let limits = &generation.config.limits;
        let policy = route
            .upstream_policy
            .as_deref()
            .unwrap_or(&generation.upstream_defaults);
        let deadline = deadline.min(tokio::time::Instant::now() + policy.request);
        let secure = origin_headers.secure;
        origin_headers.apply(&mut request, &endpoint);
        let conditional = fill.conditional(request.headers_mut(), policy.cache_revalidation);
        if let Some(policy) = &route.headers {
            policy.request.apply(request.headers_mut());
        }
        if headers_exceed_limits(request.headers(), limits) {
            return Ok(false);
        }
        let (mut lease, _) = tokio::time::timeout_at(
            deadline,
            pool.acquire_with(generation.clone(), endpoint.clone(), false, policy),
        )
        .await??;
        lease.arm_deadline(deadline);
        let header_deadline = policy.header_deadline(tokio::time::Instant::now(), deadline);
        let response = tokio::time::timeout_at(header_deadline, async {
            if cfg!(feature = "application") && route.application.is_some() {
                let authority = authority.take().expect("validated request authority");
                let upload_error = AtomicU8::new(0);
                let context = crate::application::Contextual {
                    route: &generation.applications[&route.id],
                    authority: &authority,
                    client,
                    secure,
                    length: Some(0),
                    buffers: generation
                        .application_buffers
                        .as_ref()
                        .expect("application buffer budget"),
                    limits,
                    policy,
                    upload_error: &upload_error,
                };
                lease
                    .application_request(request, context)
                    .await
                    .map(|response| response.map(OriginBody::Application))
            } else {
                lease
                    .send_request(request, None)
                    .await
                    .map(|response| response.map(OriginBody::Http))
                    .map_err(anyhow::Error::from)
            }
        })
        .await??;
        if invalid_framing(response.headers()) || headers_exceed_limits(response.headers(), limits)
        {
            lease.health_result(false);
            return Ok(false);
        }
        let (mut parts, body) = response.into_parts();
        strip_hop(&mut parts.headers);
        strip_upstream_controls(&mut parts.headers);
        let outlier = endpoint.config.resilience.as_ref().is_some_and(|settings| {
            settings.eject_on_gateway_status && matches!(parts.status.as_u16(), 502..=504)
        });
        lease.health_result(!outlier);
        if parts.status.is_server_error() {
            return Ok(false);
        }
        if conditional && parts.status == StatusCode::NOT_MODIFIED {
            lease.complete(body.is_end_stream());
            return Ok(fill.refreshed(&parts.headers).await.is_some());
        }

        // Use the same storage policy and completeness checks as foreground fills.
        if let Some(capture) = fill.capture(parts.status, &parts.headers, false).await {
            let published = match body {
                OriginBody::Fast(body) => capture.collect(body).await,
                OriginBody::Http(body) => capture.collect(body).await,
                OriginBody::Application(body) => capture.collect(body).await,
                OriginBody::Buffered(_) | OriginBody::Progressive(_) => {
                    unreachable!("revalidation does not buffer")
                }
            };
            lease.complete(published);
            return Ok(published);
        }
        Ok(false)
    }
}

pub(crate) trait RequestBody: Body<Data = Bytes> + Send + Sync + Unpin + 'static {
    const HTTP3: bool;
}
impl RequestBody for Incoming {
    const HTTP3: bool = false;
}

pub async fn handle<B>(
    req: Request<B>,
    socket_peer: Peer,
    peer: Option<HeaderValue>,
    state: Arc<State>,
    secure: bool,
    client_slot: Arc<OwnedSemaphorePermit>,
    downstream: Option<u64>,
) -> Result<Response<ProxyBody>, Infallible>
where
    B: RequestBody,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let started = Instant::now();
    let generation = state.generation.read().unwrap().clone();
    let limits = &generation.config.limits;
    let mut deadline = tokio::time::Instant::now() + Duration::from_millis(limits.request_ms);
    let inbound_version = req.version();
    let is_h2 = inbound_version == hyper::Version::HTTP_2;
    let is_h3 = B::HTTP3;
    let multiplexed = is_h2 || is_h3;
    let grpc = grpc_request(req.headers());
    let request_id_header = new_request_id();
    let id = request_id_header.to_str().expect("ASCII request ID");
    diagnostics::emit("request_started", || {
        let offer = req
            .headers()
            .get("x-cauce-bench-offer")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        serde_json::json!({
            "downstream": downstream, "request_id": id, "offer": offer,
            "generation": generation.version, "protocol": if is_h3 { "http3" } else if is_h2 { "http2" } else { "http1" },
        })
    });
    let trace = req
        .headers()
        .get("traceparent")
        .filter(|h| h.to_str().is_ok_and(telemetry::traceparent))
        .cloned();
    let event = state.logger.enabled().then(|| Event {
        schema_version: "1.1",
        event_id: uuid::Uuid::new_v4(),
        timestamp: time::OffsetDateTime::now_utc(),
        instance_id: state.instance_id.clone(),
        config_version: generation.version,
        request_id: id.to_owned(),
        traceparent: trace
            .as_ref()
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned),
        route_id: None,
        upstream_id: None,
        method: match *req.method() {
            hyper::Method::GET => "GET",
            hyper::Method::POST => "POST",
            hyper::Method::PUT => "PUT",
            hyper::Method::DELETE => "DELETE",
            hyper::Method::PATCH => "PATCH",
            hyper::Method::HEAD => "HEAD",
            hyper::Method::OPTIONS => "OPTIONS",
            _ => "OTHER",
        },
        path: None,
        protocol: if is_h3 {
            "HTTP/3"
        } else if is_h2 {
            "HTTP/2"
        } else {
            "HTTP/1.1"
        },
        status: 0,
        duration_ms: 0.0,
        transfer_ms: None,
        request_bytes: 0,
        response_bytes: 0,
        outcome: "pending",
        error_direction: None,
        error_category: None,
        error_phase: None,
        reason: None,
        backpressure_observations: None,
        attempts: vec![],
    });
    state
        .logger
        .metrics
        .requests
        .fetch_add(1, Ordering::Relaxed);
    macro_rules! reject {
        ($status:ident, $reason:literal) => {
            return Ok(record_error(
                &state,
                &request_id_header,
                event,
                started,
                StatusCode::$status,
                $reason,
            ))
        };
    }
    if !state.ready.load(Ordering::Acquire) {
        reject!(SERVICE_UNAVAILABLE, "draining");
    }
    let global_slot = match state.requests.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            reject!(SERVICE_UNAVAILABLE, "request_capacity");
        }
    };
    if req.method() == hyper::Method::CONNECT
        || (!multiplexed && (req.uri().authority().is_some() || req.uri().scheme().is_some()))
    {
        reject!(BAD_REQUEST, "origin_form_required");
    }
    if inbound_version != hyper::Version::HTTP_11 && !multiplexed {
        reject!(HTTP_VERSION_NOT_SUPPORTED, "http_11_or_2_required");
    }
    if multiplexed
        && (req.uri().scheme_str() != Some(if secure { "https" } else { "http" })
            || [
                "connection",
                "keep-alive",
                "proxy-connection",
                "transfer-encoding",
                "upgrade",
            ]
            .iter()
            .any(|h| req.headers().contains_key(*h))
            || req
                .headers()
                .get_all("te")
                .iter()
                .any(|h| !h.as_bytes().eq_ignore_ascii_case(b"trailers")))
    {
        if is_h3 {
            reject!(BAD_REQUEST, "invalid_http3_headers");
        }
        reject!(BAD_REQUEST, "invalid_http2_headers");
    }
    if grpc {
        if !is_h2 {
            reject!(HTTP_VERSION_NOT_SUPPORTED, "grpc_requires_http2");
        }
        if req.headers().get_all("grpc-timeout").iter().count() > 1 {
            reject!(BAD_REQUEST, "invalid_grpc_timeout");
        }
        if let Some(value) = req.headers().get("grpc-timeout") {
            let Some(timeout) = value.to_str().ok().and_then(grpc_timeout) else {
                reject!(BAD_REQUEST, "invalid_grpc_timeout");
            };
            deadline = deadline.min(
                tokio::time::Instant::now() + timeout.min(Duration::from_millis(limits.request_ms)),
            );
        }
    }
    if invalid_framing(req.headers()) {
        reject!(BAD_REQUEST, "ambiguous_framing");
    }
    let hard_deadline = deadline
        + if grpc {
            crate::transport::GRPC_STATUS_GRACE
        } else {
            Duration::ZERO
        };
    crate::transport::tighten_stream_deadline(hard_deadline);
    if headers_exceed_limits(req.headers(), limits) {
        reject!(REQUEST_HEADER_FIELDS_TOO_LARGE, "header_limit");
    }
    let host_count = req.headers().get_all(HOST).iter().count();
    if (!multiplexed && host_count != 1) || (multiplexed && host_count > 1) {
        reject!(BAD_REQUEST, "single_host_required");
    }
    let header_host = req.headers().get(HOST).and_then(|h| h.to_str().ok());
    let authority = if multiplexed {
        req.uri().authority().map(|a| a.as_str())
    } else {
        None
    };
    if authority
        .zip(header_host)
        .is_some_and(|(a, h)| !a.eq_ignore_ascii_case(h))
    {
        reject!(BAD_REQUEST, "conflicting_authority");
    }
    let host = authority.or(header_host).unwrap_or("");
    if host.is_empty() || host.contains('@') {
        reject!(BAD_REQUEST, "single_host_required");
    }
    let websocket = match crate::websocket::request(&req) {
        Ok(h) => h,
        Err(reason) => {
            return Ok(record_error(
                &state,
                &request_id_header,
                event,
                started,
                if reason == "unsupported_upgrade" {
                    StatusCode::NOT_IMPLEMENTED
                } else {
                    StatusCode::BAD_REQUEST
                },
                reason,
            ));
        }
    };
    if !normal_path(req.uri().path()) {
        reject!(BAD_REQUEST, "ambiguous_path");
    }
    #[cfg(feature = "acme")]
    if !secure && req.method() == hyper::Method::GET && req.body().is_end_stream() {
        let host = if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host)
        };
        if let Some(token) = state
            .acme
            .as_ref()
            .and_then(|acme| acme.challenge(&host, req.uri().path()))
        {
            let mut response = reply(StatusCode::OK, "");
            *response.body_mut() = body::full(token);
            response
                .headers_mut()
                .insert("content-type", HeaderValue::from_static("text/plain"));
            response
                .headers_mut()
                .insert("cache-control", HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(X_REQUEST_ID, request_id_header.clone());
            *response.version_mut() = inbound_version;
            let completion = crate::content::Completion {
                event,
                started,
                logger: state.logger.clone(),
                slot: crate::admission::RequestSlot::new(global_slot, None),
            };
            return Ok(completion.wrap(response, limits, deadline));
        }
    }
    let identity = generation
        .config
        .real_ip
        .as_ref()
        .and_then(|policy| socket_peer.ip().map(|ip| policy.resolve(ip, req.headers())));
    if let Some(identity) = &identity {
        diagnostics::emit(
            "client_identity",
            || serde_json::json!({"peer": socket_peer.ip(), "client": identity.client, "request_id": id}),
        );
    }
    let client_peer = identity
        .as_ref()
        .map_or(socket_peer, |value| Peer::Ip(value.client))
        .canonical();
    Ok(drive(
        req,
        Dispatch {
            generation,
            state,
            global_slot: crate::admission::RequestSlot::new(global_slot, None),
            client_slot,
            peer,
            socket_peer,
            identity,
            client_peer,
            websocket,
            trace,
            secure,
            is_h3,
            grpc,
            downstream,
            started,
            deadline,
            hard_deadline,
            id: request_id_header,
            event,
            navigation: crate::execution::Navigation::default(),
            evaluation_budget: crate::expression::Budget::default(),
            original_uri: None,
            named: None,
            child_scope: None,
            observe_child_upstream: false,
        },
    )
    .await)
}

struct Dispatch {
    generation: Arc<Generation>,
    state: Arc<State>,
    global_slot: crate::admission::RequestSlot,
    client_slot: Arc<OwnedSemaphorePermit>,
    peer: Option<HeaderValue>,
    socket_peer: Peer,
    identity: Option<crate::identity::Identity>,
    client_peer: Peer,
    websocket: Option<crate::websocket::Handshake>,
    trace: Option<HeaderValue>,
    secure: bool,
    is_h3: bool,
    grpc: bool,
    downstream: Option<u64>,
    started: Instant,
    deadline: tokio::time::Instant,
    hard_deadline: tokio::time::Instant,
    id: HeaderValue,
    event: Option<Event>,
    navigation: crate::execution::Navigation,
    evaluation_budget: crate::expression::Budget,
    original_uri: Option<hyper::Uri>,
    named: Option<(String, Box<str>)>,
    child_scope: Option<crate::subrequest::Scope>,
    observe_child_upstream: bool,
}

impl RequestBody for http_body_util::Empty<Bytes> {
    const HTTP3: bool = false;
}

impl RequestBody for http_body_util::Full<Bytes> {
    const HTTP3: bool = false;
}

fn apply_navigation_status(
    navigation: &crate::execution::Navigation,
    response: &mut Response<ProxyBody>,
    sent_response: bool,
) {
    let status = navigation.response_status(response.status(), sent_response);
    if status != response.status() {
        *response.status_mut() = status;
        if matches!(status.as_u16(), 204 | 205 | 304) {
            let headers = response.headers_mut();
            for name in [CONTENT_LENGTH, TRANSFER_ENCODING, hyper::header::TRAILER] {
                headers.remove(name);
            }
            *response.body_mut() = body::full("");
        }
    }
}

fn request_without_body<B>(
    request: Request<B>,
    as_get: bool,
) -> Request<http_body_util::Empty<Bytes>> {
    let mut request = request.map(|_| http_body_util::Empty::new());
    let headers = request.headers_mut();
    for name in [
        CONTENT_LENGTH,
        TRANSFER_ENCODING,
        hyper::header::TRAILER,
        hyper::header::EXPECT,
    ] {
        headers.remove(name);
    }
    if as_get && request.method() != hyper::Method::HEAD {
        *request.method_mut() = hyper::Method::GET;
    }
    request
}

struct TransitBody(http_body_util::combinators::BoxBody<Bytes, body::BoxError>);

impl Body for TransitBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        std::pin::Pin::new(&mut self.get_mut().0)
            .poll_frame(cx)
            .map(|frame| frame.map(|frame| frame.map_err(std::io::Error::other)))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.0.size_hint()
    }
}

impl RequestBody for TransitBody {
    const HTTP3: bool = false;
}

impl TransitBody {
    fn erase<B>(body: B) -> Self
    where
        B: RequestBody,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        use http_body_util::BodyExt;
        Self(body.map_err(Into::into).boxed())
    }
}

struct Continuation {
    request: Request<TransitBody>,
    context: Dispatch,
}

enum DispatchResult {
    Response(Response<ProxyBody>),
    Navigate(Box<Continuation>),
}

async fn drive<B>(request: Request<B>, context: Dispatch) -> Response<ProxyBody>
where
    B: RequestBody,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    // Drop each completed dispatch before entering the next location. This
    // keeps a full rewrite budget independent of the worker stack size.
    let mut outcome = dispatch(request, context).await;
    loop {
        match outcome {
            DispatchResult::Response(response) => return response,
            DispatchResult::Navigate(next) => {
                let Continuation { request, context } = *next;
                outcome = dispatch(request, context).await;
            }
        }
    }
}

fn child_request<B>(
    parent: &Request<B>,
    target: &hyper::http::uri::PathAndQuery,
    method: hyper::Method,
    forwarded: &[HeaderName],
) -> Request<TransitBody> {
    let mut request = Request::new(TransitBody::erase(http_body_util::Empty::<Bytes>::new()));
    *request.method_mut() = method;
    let mut parts = parent.uri().clone().into_parts();
    parts.path_and_query = Some(target.clone());
    *request.uri_mut() = hyper::Uri::from_parts(parts).expect("compiled child URI");
    if let Some(value) = parent.headers().get(HOST) {
        request.headers_mut().insert(HOST, value.clone());
    }
    for name in forwarded {
        for value in parent.headers().get_all(name) {
            request.headers_mut().append(name.clone(), value.clone());
        }
    }
    request
}

fn subrequest(
    request: Request<TransitBody>,
    mut context: Dispatch,
    capture_limit: Option<usize>,
) -> crate::subrequest::Job {
    struct ChildTask<T>(tokio::task::JoinHandle<T>);
    impl<T> Drop for ChildTask<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    Box::pin(async move {
        use crate::subrequest::Failure;
        let permit = context
            .state
            .subrequests
            .clone()
            .try_acquire_owned()
            .map_err(|_| Failure::Capacity)?;
        let capture = capture_limit
            .map(|limit| {
                crate::subrequest::Capture::reserve(&context.state.subrequest_captures, limit)
            })
            .transpose()?;
        let scope = context.child_scope.clone().expect("admitted child scope");
        let deadline = context
            .deadline
            .min(tokio::time::Instant::now() + Duration::from_secs(1));
        context.deadline = deadline;
        context.hard_deadline = deadline;
        let mut child = ChildTask(tokio::spawn(async move {
            let _permit = permit;
            tokio::time::timeout_at(deadline, async move {
                let response = drive(request, context).await;
                crate::subrequest::observe(response, capture, &scope).await
            })
            .await
            .map_err(|_| Failure::Deadline)?
        }));
        (&mut child.0).await.map_err(|_| Failure::Body)?
    })
}

fn ssi_jobs(parent: Request<()>, template: Dispatch) -> crate::ssi::Includes {
    Box::new(move |target| {
        let (scope, sequence) = template.child_scope.as_ref()?.begin()?;
        let child = child_request(&parent, target, hyper::Method::GET, &[]);
        let context = Dispatch {
            generation: template.generation.clone(),
            state: template.state.clone(),
            global_slot: template.global_slot.global(),
            client_slot: template.client_slot.clone(),
            peer: template.peer.clone(),
            socket_peer: template.socket_peer,
            identity: template.identity.clone(),
            client_peer: template.client_peer,
            websocket: None,
            trace: None,
            secure: template.secure,
            is_h3: false,
            grpc: false,
            downstream: template.downstream,
            started: Instant::now(),
            deadline: template.deadline,
            hard_deadline: template.hard_deadline,
            id: child_request_id(template.id.to_str().expect("ASCII request ID"), sequence),
            event: None,
            navigation: crate::execution::Navigation::subrequest(),
            evaluation_budget: crate::expression::Budget::default(),
            original_uri: None,
            named: None,
            child_scope: Some(scope),
            observe_child_upstream: false,
        };
        Some(subrequest(child, context, Some(64 * 1024)))
    })
}

async fn dispatch<B>(mut req: Request<B>, context: Dispatch) -> DispatchResult
where
    B: RequestBody,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let Dispatch {
        generation,
        state,
        global_slot,
        client_slot,
        mut peer,
        socket_peer,
        mut identity,
        client_peer,
        websocket,
        mut trace,
        secure,
        is_h3,
        grpc,
        downstream,
        started,
        mut deadline,
        hard_deadline,
        id: request_id_header,
        mut event,
        mut navigation,
        mut evaluation_budget,
        mut original_uri,
        named,
        mut child_scope,
        observe_child_upstream,
    } = context;
    let id = request_id_header.to_str().expect("ASCII request ID");
    let limits = &generation.config.limits;
    let inbound_version = req.version();
    let host = req
        .uri()
        .authority()
        .map(|value| value.as_str())
        .or_else(|| {
            req.headers()
                .get(HOST)
                .and_then(|value| value.to_str().ok())
        })
        .expect("validated request authority");
    let host = if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    };
    macro_rules! reject {
        ($status:ident, $reason:literal) => {
            return DispatchResult::Response(record_error(
                &state,
                &request_id_header,
                event,
                started,
                StatusCode::$status,
                $reason,
            ))
        };
    }
    let mut rewritten = None;
    if let Some(action) = navigation
        .external()
        .then(|| generation.config.server_rewrites.get(host.as_ref()))
        .flatten()
    {
        match action.apply(req.uri().path(), req.uri().query()) {
            Ok(Some(crate::actions::Outcome::Rewrite(target))) => {
                navigation.server_rewrite();
                rewritten = Some(target);
            }
            Ok(None) => {}
            Err(()) => reject!(BAD_REQUEST, "invalid_server_rewrite"),
            Ok(Some(_)) => unreachable!("validated server rewrite action"),
        }
    }
    let routed_path = rewritten
        .as_ref()
        .map_or_else(|| req.uri().path(), |target| target.path());
    let found = if let Some((server, name)) = &named {
        let Some(route) = generation.named_route(server, name) else {
            reject!(NOT_FOUND, "route_not_found");
        };
        crate::routing::Selection {
            route,
            captures: None,
        }
    } else {
        match generation.route(&host, routed_path, &mut evaluation_budget.regex) {
            Ok(Some(found)) => found,
            Ok(None) => reject!(NOT_FOUND, "route_not_found"),
            Err(crate::pcre::MatchError::Limit) => {
                reject!(INTERNAL_SERVER_ERROR, "route_regex_limit")
            }
            Err(crate::pcre::MatchError::Engine) => {
                reject!(INTERNAL_SERVER_ERROR, "route_regex_error")
            }
        }
    };
    let mut authorization_bindings = Vec::new();
    let mut captures = found.captures;
    let mut route = found.route;
    macro_rules! evaluation {
        ($uri:expr, $original:expr, $route:expr) => {{
            crate::expression::Evaluation::new(
                crate::expression::RequestValues {
                    current: $uri,
                    original: $original,
                    method: req.method(),
                    authority: req
                        .uri()
                        .authority()
                        .map(|authority| authority.as_str())
                        .or_else(|| {
                            req.headers()
                                .get(HOST)
                                .and_then(|value| value.to_str().ok())
                        })
                        .unwrap_or_default(),
                    server_name: &$route.host,
                    secure,
                    client: client_peer,
                    socket_peer,
                    request_id: id,
                    captures: captures.as_ref(),
                },
                &generation.config.variable_program,
                &mut evaluation_budget,
            )
            .authorized(&authorization_bindings)
        }};
    }
    if !navigation.allowed(route) {
        reject!(NOT_FOUND, "route_not_found");
    }
    if route.action.is_some() {
        while let Some(action) = &route.action {
            let (path, args) = rewritten.as_ref().map_or_else(
                || (req.uri().path(), req.uri().query()),
                |uri| (uri.path(), uri.query()),
            );
            match action.apply(path, args) {
                Err(()) => reject!(BAD_REQUEST, "invalid_rewrite_destination"),
                Ok(None) => break,
                Ok(Some(outcome)) => {
                    use crate::actions::Outcome;
                    let outcome = if let Outcome::EvaluateRewrite(expression, mode) = outcome {
                        let current = rewritten.as_ref().map(|target| {
                            let mut parts = req.uri().clone().into_parts();
                            parts.path_and_query = Some(target.clone());
                            hyper::Uri::from_parts(parts).expect("compiled rewrite URI")
                        });
                        let destination = match expression.literal() {
                            Some(value) => Ok(value.clone()),
                            None => expression.evaluate(&mut evaluation!(
                                current.as_ref().unwrap_or(req.uri()),
                                original_uri.as_ref().unwrap_or_else(|| req.uri()),
                                route
                            )),
                        }
                        .and_then(|value| crate::actions::rewrite_target(&value, args, mode));
                        let Ok(target) = destination else {
                            reject!(BAD_REQUEST, "invalid_rewrite_expression");
                        };
                        Outcome::Rewrite(target)
                    } else {
                        outcome
                    };
                    let prepared;
                    let mut evaluation = None;
                    let redirect = match &outcome {
                        Outcome::Redirect(status, value) => Some((*status, value.clone())),
                        Outcome::EvaluateRedirect(status, expression) => {
                            prepared = rewritten.as_ref().map(|target| {
                                let mut parts = req.uri().clone().into_parts();
                                parts.path_and_query = Some(target.clone());
                                hyper::Uri::from_parts(parts).expect("compiled redirect URI")
                            });
                            let context = evaluation.insert(evaluation!(
                                prepared.as_ref().unwrap_or(req.uri()),
                                original_uri.as_ref().unwrap_or_else(|| req.uri()),
                                route
                            ));
                            let result = expression
                                .evaluate(context)
                                .and_then(|value| crate::actions::redirect_header(&value));
                            let Ok(location) = result else {
                                reject!(BAD_REQUEST, "invalid_redirect_expression");
                            };
                            Some((*status, location))
                        }
                        _ => None,
                    };
                    if let Some((status, location)) = redirect {
                        let mut response = reply(status, "");
                        response
                            .headers_mut()
                            .insert(hyper::header::LOCATION, location);
                        apply_navigation_status(&navigation, &mut response, false);
                        if let Some(expiry) = &route.http_policy.expires {
                            expiry.apply(&mut response);
                        }
                        if let Some(policy) = &route.headers {
                            let current = rewritten.as_ref().map(|target| {
                                let mut parts = req.uri().clone().into_parts();
                                parts.path_and_query = Some(target.clone());
                                hyper::Uri::from_parts(parts).expect("compiled redirect URI")
                            });
                            let preparation = if policy.needs_evaluation() {
                                // The destination and additions share the request budget.
                                if let Some(context) = evaluation.as_mut() {
                                    context.set_response(response.status(), None);
                                    Some(policy.prepare_response(context, response.status()))
                                } else {
                                    Some(
                                        policy.prepare_response(
                                            &mut evaluation!(
                                                current.as_ref().unwrap_or(req.uri()),
                                                original_uri.as_ref().unwrap_or_else(|| req.uri()),
                                                route
                                            )
                                            .response(response.status(), None),
                                            response.status(),
                                        ),
                                    )
                                }
                            } else {
                                None
                            };
                            if policy
                                .finish_response(&mut response, preparation.as_ref())
                                .is_err()
                                || headers_exceed_limits(response.headers(), limits)
                            {
                                reject!(INTERNAL_SERVER_ERROR, "redirect_header_policy_limit");
                            }
                        }
                        if let Some(event) = &mut event {
                            event.route_id = Some(route.id.clone());
                        }
                        response
                            .headers_mut()
                            .insert(X_REQUEST_ID, request_id_header.clone());
                        *response.version_mut() = inbound_version;
                        let completion = crate::content::Completion {
                            event,
                            started,
                            logger: state.logger.clone(),
                            slot: global_slot,
                        };
                        return DispatchResult::Response(
                            completion.wrap(response, limits, deadline),
                        );
                    }
                    use crate::execution::Transition;
                    let next = match outcome {
                        crate::actions::Outcome::Rewrite(target) => {
                            if !navigation.enter(Transition::Rewrite) {
                                reject!(INTERNAL_SERVER_ERROR, "internal_redirect_limit");
                            }
                            let next = generation.route(
                                &host,
                                target.path(),
                                &mut evaluation_budget.regex,
                            );
                            match next {
                                Ok(Some(found)) => {
                                    captures = found.captures;
                                    rewritten = Some(target);
                                    Some(found.route)
                                }
                                Ok(None) => None,
                                Err(crate::pcre::MatchError::Limit) => {
                                    reject!(INTERNAL_SERVER_ERROR, "route_regex_limit")
                                }
                                Err(crate::pcre::MatchError::Engine) => {
                                    reject!(INTERNAL_SERVER_ERROR, "route_regex_error")
                                }
                            }
                        }
                        crate::actions::Outcome::Named(name) => {
                            if !navigation.enter(Transition::Named) {
                                reject!(INTERNAL_SERVER_ERROR, "internal_redirect_limit");
                            }
                            captures = None;
                            generation.named_route(&route.host, name)
                        }
                        crate::actions::Outcome::Redirect(..)
                        | crate::actions::Outcome::EvaluateRedirect(..)
                        | crate::actions::Outcome::EvaluateRewrite(..) => unreachable!(),
                    };
                    let Some(next) = next else {
                        reject!(NOT_FOUND, "route_not_found")
                    };
                    if !navigation.allowed(next) {
                        reject!(NOT_FOUND, "route_not_found");
                    }
                    route = next;
                }
            }
        }
    }
    if let Some(target) = rewritten {
        let mut parts = req.uri().clone().into_parts();
        parts.path_and_query = Some(target);
        let previous = std::mem::replace(
            req.uri_mut(),
            hyper::Uri::from_parts(parts).expect("validated internal URI"),
        );
        original_uri.get_or_insert(previous);
    }
    let upstream_policy = route
        .upstream_policy
        .as_deref()
        .unwrap_or(&generation.upstream_defaults);
    let mut lab_policy = *upstream_policy;
    lab_policy.lab_fast = crate::fast_upstream::enabled(&route.id)
        && req.body().is_end_stream()
        && req.method() == hyper::Method::GET
        && !req.headers().contains_key(hyper::header::UPGRADE)
        && !grpc
        && !upstream_policy.http1_wire_idle
        && route.application.is_none();
    let upstream_policy = &lab_policy;
    if route.upstream_policy.is_some() {
        deadline = deadline.min(tokio::time::Instant::from_std(started) + upstream_policy.request);
    }
    let hard_deadline = hard_deadline.min(
        deadline
            + if grpc {
                crate::transport::GRPC_STATUS_GRACE
            } else {
                Duration::ZERO
            },
    );
    if !child_scope
        .as_ref()
        .is_some_and(crate::subrequest::Scope::is_child)
    {
        crate::transport::tighten_stream_deadline(hard_deadline);
    }
    if let Some(event) = &mut event {
        event.route_id = Some(route.id.clone());
        event.path = (!route.path_prefix.is_empty()).then(|| route.path_prefix.clone());
    }
    let downstream_upgrade = websocket.as_ref().map(|_| hyper::upgrade::on(&mut req));
    if req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|n| n > limits.max_body_bytes)
    {
        reject!(PAYLOAD_TOO_LARGE, "body_limit");
    }
    macro_rules! finish_rejection {
        ($status:expr, $reason:literal, $content:expr, $challenges:expr) => {{
            let status = $status;
            let mut response = reply(status, $reason);
            if let Some(content) = $content {
                *response.body_mut() = body::full(content);
            }
            if status == StatusCode::UNAUTHORIZED {
                for value in $challenges {
                    response
                        .headers_mut()
                        .append(hyper::header::WWW_AUTHENTICATE, value);
                }
            }
            if let Some(policy) = &route.headers {
                let prepared = policy.needs_evaluation().then(|| {
                    policy.prepare_response(
                        &mut evaluation!(
                            req.uri(),
                            original_uri.as_ref().unwrap_or_else(|| req.uri()),
                            route
                        )
                        .response(status, None),
                        status,
                    )
                });
                if policy
                    .finish_response(&mut response, prepared.as_ref())
                    .is_err()
                    || headers_exceed_limits(response.headers(), limits)
                {
                    reject!(INTERNAL_SERVER_ERROR, "rejection_header_limit");
                }
            }
            log_rejection(&state, event, started, status, $reason);
            response
                .headers_mut()
                .insert(X_REQUEST_ID, request_id_header.clone());
            *response.version_mut() = inbound_version;
            let completion = crate::content::Completion {
                event: None,
                started,
                slot: global_slot,
                logger: state.logger.clone(),
            };
            return DispatchResult::Response(completion.wrap(response, limits, deadline));
        }};
    }
    if route
        .allow_clients
        .as_ref()
        .is_some_and(|networks| client_peer.ip().is_none_or(|ip| !networks.contains(ip)))
    {
        finish_rejection!(
            StatusCode::FORBIDDEN,
            "client_not_allowed",
            None::<Bytes>,
            []
        );
    }
    macro_rules! child_context {
        ($global:expr, $scope:expr, $sequence:expr, $child_deadline:expr) => {
            Dispatch {
                generation: generation.clone(),
                state: state.clone(),
                global_slot: $global.global(),
                client_slot: client_slot.clone(),
                peer: peer.clone(),
                socket_peer,
                identity: identity.clone(),
                client_peer,
                websocket: None,
                trace: None,
                secure,
                is_h3: false,
                grpc: false,
                downstream,
                started: Instant::now(),
                deadline: $child_deadline,
                hard_deadline: $child_deadline,
                id: child_request_id(id, $sequence),
                event: None,
                navigation: crate::execution::Navigation::subrequest(),
                evaluation_budget: crate::expression::Budget::default(),
                original_uri: None,
                named: None,
                child_scope: Some($scope),
                observe_child_upstream: false,
            }
        };
    }
    let address = route.http_policy.access.as_ref().and_then(|policy| {
        policy.decide(
            req.method(),
            identity
                .as_ref()
                .map_or(socket_peer, |value| Peer::Ip(value.client)),
        )
    });
    use crate::access::Decision;
    use crate::authentication::Satisfy;
    if let Some(auth) = route
        .http_policy
        .authentication
        .as_ref()
        .filter(|policy| policy.enabled())
    {
        let any = auth.satisfy == Some(Satisfy::Any);
        let mut challenges = Vec::new();
        let denied = 'authorize: {
            use StatusCode as Status;
            if address == Some(Decision::Deny) && !any {
                break 'authorize Some(Status::FORBIDDEN);
            }
            if address == Some(Decision::Allow) && any {
                break 'authorize None;
            }
            let mut denial = (address == Some(Decision::Deny)).then_some(Status::FORBIDDEN);
            if let Some(basic) = auth.basic() {
                let password_deadline =
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(5));
                match basic
                    .verify(req.headers(), &state.password_checks, password_deadline)
                    .await
                {
                    Ok(true) if any => break 'authorize None,
                    Ok(true) => (),
                    Ok(false) => {
                        challenges.push(basic.challenge());
                        denial = Some(Status::UNAUTHORIZED);
                        if !any {
                            break 'authorize denial;
                        }
                    }
                    Err(()) => break 'authorize Some(Status::SERVICE_UNAVAILABLE),
                }
            }
            if let Some(authorization) = auth.request() {
                let auth_deadline = deadline;
                let Some((scope, sequence)) = child_scope
                    .get_or_insert_with(crate::subrequest::Scope::root)
                    .begin()
                else {
                    break 'authorize Some(Status::INTERNAL_SERVER_ERROR);
                };
                let child = child_request(
                    &req,
                    authorization.target(),
                    hyper::Method::GET,
                    &authorization.forwarded,
                );
                let mut context = child_context!(global_slot, scope, sequence, auth_deadline);
                context.observe_child_upstream = authorization.observes_upstream();
                let observed = subrequest(child, context, None).await;
                let Ok(observed) = observed else {
                    break 'authorize Some(Status::INTERNAL_SERVER_ERROR);
                };
                match observed.status {
                    code if code.is_success() => {
                        let Ok(values) = authorization.extract(&observed, &mut evaluation_budget)
                        else {
                            break 'authorize Some(Status::INTERNAL_SERVER_ERROR);
                        };
                        authorization_bindings = values;
                        if any {
                            break 'authorize None;
                        }
                    }
                    Status::UNAUTHORIZED => {
                        challenges.extend(
                            observed
                                .headers
                                .get_all(hyper::header::WWW_AUTHENTICATE)
                                .iter()
                                .cloned(),
                        );
                        denial = Some(Status::UNAUTHORIZED);
                    }
                    Status::FORBIDDEN => {
                        denial.get_or_insert(Status::FORBIDDEN);
                    }
                    _ => break 'authorize Some(Status::INTERNAL_SERVER_ERROR),
                }
            }
            denial
        };
        if let Some(status) = denied {
            finish_rejection!(status, "authorization_failed", None::<Bytes>, challenges);
        }
    } else if address == Some(Decision::Deny) {
        finish_rejection!(
            StatusCode::FORBIDDEN,
            "ordered_access_denied",
            None::<Bytes>,
            []
        );
    }
    let mut rule_guard = None;
    if let Some(zone) = route.rate_zone.as_ref().map(|name| &state.rate_zones[name]) {
        let result = zone.admit(client_peer, &route.id);
        let Some(rule) = result.filter(|rule| {
            rule.delay.is_zero() || tokio::time::Instant::now() + rule.delay < deadline
        }) else {
            let (status, custom) = zone.rejection();
            finish_rejection!(status, "route_admission", custom, []);
        };
        rule_guard = rule.guard;
        if !rule.delay.is_zero() {
            tokio::time::sleep(rule.delay).await;
            if tokio::time::Instant::now() >= deadline {
                if grpc {
                    return DispatchResult::Response(record_grpc_deadline(
                        &state,
                        &request_id_header,
                        event,
                        started,
                    ));
                }
                reject!(GATEWAY_TIMEOUT, "request_deadline");
            }
        }
    }
    let slot = global_slot.for_route(rule_guard);
    let mut mirrored_body = None;
    if let Some(mirror) = route
        .http_policy
        .mirror
        .as_deref()
        .and_then(crate::authentication::Setting::enabled)
        .filter(|_| {
            !grpc
                && websocket.is_none()
                && !child_scope
                    .as_ref()
                    .is_some_and(crate::subrequest::Scope::is_child)
        })
    {
        let child_deadline = deadline.min(tokio::time::Instant::now() + Duration::from_secs(1));
        let mut can_mirror = true;
        if let Some(buffer) = mirror.body_buffer.filter(|_| !req.body().is_end_stream()) {
            let known = crate::application::length(&req).ok().flatten();
            if let Some(length) = known.filter(|length| Some(*length) <= mirror.body_limit()) {
                use crate::upstream_buffer::{Error, Replay};
                match Replay::capture(
                    req.body_mut(),
                    Some(length),
                    buffer,
                    &state.upstream_buffers,
                    upstream_policy.write_idle,
                    deadline,
                )
                .await
                {
                    Ok(replay) => {
                        req.headers_mut().remove(TRANSFER_ENCODING);
                        req.headers_mut()
                            .insert(CONTENT_LENGTH, HeaderValue::from(replay.len));
                        mirrored_body = Some(replay);
                    }
                    // Memory capacity is reserved before consuming a known-length upload.
                    Err(Error::Capacity) => can_mirror = false,
                    Err(Error::Timeout) => reject!(REQUEST_TIMEOUT, "mirror_upload_timeout"),
                    Err(Error::Framing | Error::Limit | Error::Storage) => {
                        reject!(BAD_REQUEST, "mirror_upload_framing")
                    }
                }
            } else {
                can_mirror = false;
            }
        }
        if can_mirror {
            let scope = child_scope.get_or_insert_with(crate::subrequest::Scope::root);
            for configured in mirror.targets() {
                let Ok(crate::execution::Destination::Path(target)) =
                    crate::execution::Destination::path(
                        configured.as_str().as_bytes(),
                        configured
                            .query()
                            .is_none()
                            .then(|| req.uri().query())
                            .flatten(),
                    )
                else {
                    continue;
                };
                let Some((child_scope, sequence)) = scope.begin() else {
                    break;
                };
                let mut child =
                    child_request(&req, &target, req.method().clone(), &mirror.forwarded);
                if let Some(bytes) = mirrored_body
                    .as_ref()
                    .and_then(crate::upstream_buffer::Replay::memory_bytes)
                {
                    child
                        .headers_mut()
                        .insert(CONTENT_LENGTH, HeaderValue::from(bytes.len()));
                    *child.body_mut() = TransitBody::erase(http_body_util::Full::new(bytes));
                }
                state.mirrors.offer(subrequest(
                    child,
                    child_context!(slot, child_scope, sequence, child_deadline),
                    None,
                ));
            }
        }
    }
    macro_rules! navigate {
        ($request:expr, $cause:expr, $destination:expr, $slot:expr) => {{
            let transition = $cause;
            if !navigation.enter(transition) {
                reject!(INTERNAL_SERVER_ERROR, "internal_redirect_limit");
            }
            if tokio::time::Instant::now() >= deadline {
                reject!(GATEWAY_TIMEOUT, "request_deadline");
            }
            let mut next = $request;
            let named = match $destination {
                crate::execution::Destination::Named(name) => Some((route.host.clone(), name)),
                crate::execution::Destination::Path(target) => {
                    let mut parts = next.uri().clone().into_parts();
                    parts.path_and_query = Some(target);
                    let previous = std::mem::replace(
                        next.uri_mut(),
                        hyper::Uri::from_parts(parts).expect("validated terminal URI"),
                    );
                    original_uri.get_or_insert(previous);
                    None
                }
            };
            let global_slot = $slot;
            if let Some(event) = &mut event {
                event.upstream_id = None;
            }
            return DispatchResult::Navigate(Box::new(Continuation {
                request: next.map(TransitBody::erase),
                context: Dispatch {
                    generation,
                    state,
                    global_slot,
                    client_slot,
                    peer,
                    socket_peer,
                    identity,
                    client_peer,
                    websocket,
                    trace,
                    secure,
                    is_h3,
                    grpc,
                    downstream,
                    started,
                    deadline,
                    hard_deadline,
                    id: request_id_header,
                    event,
                    navigation,
                    evaluation_budget,
                    original_uri,
                    named,
                    child_scope,
                    observe_child_upstream,
                },
            }));
        }};
    }
    macro_rules! error_page {
        ($page:expr, $request:expr, $can_preserve_body:expr) => {{
            use crate::execution::{Destination, PageTarget, Transition};
            let page = $page;
            match page.target {
                PageTarget::Internal(destination @ Destination::Path(_)) => {
                    let next = request_without_body($request, true);
                    let global = slot.global();
                    drop(slot);
                    navigate!(next, Transition::ErrorPage, destination, global);
                }
                PageTarget::Internal(destination) => {
                    if !$can_preserve_body {
                        reject!(BAD_GATEWAY, "error_page_body_already_sent");
                    }
                    let global = slot.global();
                    drop(slot);
                    navigate!($request, Transition::ErrorPage, destination, global);
                }
                PageTarget::External(location) => {
                    let mut external = reply(page.status.expect("compiled redirect code"), "");
                    external
                        .headers_mut()
                        .insert(hyper::header::LOCATION, location);
                    external
                }
            }
        }};
    }
    let head = req.method() == hyper::Method::HEAD;
    let mut additions = route
        .http_policy
        .addition
        .as_deref()
        .and_then(crate::authentication::Setting::enabled)
        .filter(|policy| {
            policy.active()
                && (!route.http_policy.representation.whole_input
                    || !crate::representation::no_transform(req.headers()))
                && !grpc
                && websocket.is_none()
                && !child_scope
                    .as_ref()
                    .is_some_and(crate::subrequest::Scope::is_child)
        })
        .map(|policy| {
            let jobs = policy.targets().map(|target| {
                let target = target.filter(|_| !head)?;
                let (scope, sequence) = child_scope
                    .get_or_insert_with(crate::subrequest::Scope::root)
                    .begin()?;
                let child = child_request(&req, target, hyper::Method::GET, &[]);
                Some(subrequest(
                    child,
                    child_context!(slot, scope, sequence, deadline),
                    Some(64 * 1024),
                ))
            });
            (policy, jobs)
        });
    macro_rules! apply_additions {
        ($response:expr) => {{
            if let Some((_, jobs)) = additions.take().filter(|(policy, _)| {
                policy.applies(&$response)
                    && !crate::representation::no_transform($response.headers())
            }) {
                $response =
                    crate::addition::apply($response, jobs, head, &state.subrequest_captures);
                true
            } else {
                false
            }
        }};
    }
    let compression = route
        .compression
        .as_deref()
        .filter(|_| cfg!(feature = "web"))
        .map(|policy| (policy, policy.choice(&req, grpc, websocket.is_some())));
    let filtered_exchange = !grpc
        && websocket.is_none()
        && (!route.http_policy.representation.whole_input
            || !crate::representation::no_transform(req.headers()))
        && !child_scope
            .as_ref()
            .is_some_and(crate::subrequest::Scope::is_child);
    let representation = if filtered_exchange {
        route.http_policy.representation
    } else {
        crate::representation::Plan::default()
    };
    representation.prepare(&mut req);
    let substitution = route
        .http_policy
        .substitution
        .as_deref()
        .filter(|policy| filtered_exchange && policy.enabled());
    let ssi = route
        .http_policy
        .ssi
        .as_deref()
        .filter(|policy| filtered_exchange && policy.enabled == Some(true));
    let mut includes = ssi.filter(|_| !head).map(|_| {
        let mut parent = Request::new(());
        *parent.uri_mut() = req.uri().clone();
        if let Some(host) = req.headers().get(HOST) {
            parent.headers_mut().insert(HOST, host.clone());
        }
        let scope = child_scope
            .get_or_insert_with(crate::subrequest::Scope::root)
            .clone();
        let mut context = child_context!(slot, scope, 0, deadline);
        context.id.clone_from(&request_id_header);
        ssi_jobs(parent, context)
    });
    let headers = route.headers.as_deref();
    let upstream_visibility = route.http_policy.upstream_response_headers.as_deref();
    let dynamic_headers = headers.filter(|policy| policy.needs_evaluation());
    let trailer_policy = route.http_policy.response_trailers.as_ref().filter(|_| {
        !head
            && !grpc
            && websocket.is_none()
            && (inbound_version != hyper::Version::HTTP_11
                || req
                    .headers()
                    .get(TE)
                    .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"trailers")))
            && !child_scope
                .as_ref()
                .is_some_and(crate::subrequest::Scope::is_child)
    });
    let dynamic_response = dynamic_headers.is_some()
        || trailer_policy.is_some_and(crate::headers::Additions::needs_evaluation)
        || substitution.is_some_and(crate::substitution::Policy::needs_evaluation);
    let response_request = dynamic_response.then(|| {
        let authority = req
            .uri()
            .authority()
            .map(|value| value.as_str())
            .or_else(|| {
                req.headers()
                    .get(HOST)
                    .and_then(|value| value.to_str().ok())
            })
            .unwrap_or_default();
        (
            req.uri().clone(),
            req.method().clone(),
            authority.to_owned(),
        )
    });
    macro_rules! response_evaluation {
        ($status:expr, $upstream:expr) => {{
            let (uri, method, authority) = response_request
                .as_ref()
                .expect("response expression request");
            crate::expression::Evaluation::new(
                crate::expression::RequestValues {
                    current: uri,
                    original: original_uri.as_ref().unwrap_or(uri),
                    method,
                    authority,
                    server_name: &route.host,
                    secure,
                    client: client_peer,
                    socket_peer,
                    request_id: id,
                    captures: captures.as_ref(),
                },
                &generation.config.variable_program,
                &mut evaluation_budget,
            )
            .authorized(&authorization_bindings)
            .response($status, $upstream)
        }};
    }
    macro_rules! prepare_headers {
        ($status:expr, $upstream:expr) => {{
            dynamic_headers.map(|policy| {
                policy.prepare_response(&mut response_evaluation!($status, $upstream), $status)
            })
        }};
    }
    macro_rules! prepare_trailers {
        ($status:expr, $upstream:expr) => {{
            if let Some(policy) =
                trailer_policy.filter(|_| crate::response_fields::accepts_trailers($status))
            {
                let mut evaluation = policy
                    .needs_evaluation()
                    .then(|| response_evaluation!($status, $upstream));
                let Ok(fields) = policy.trailer_fields(evaluation.as_mut(), $status) else {
                    reject!(BAD_GATEWAY, "response_trailer_policy_limit");
                };
                if headers_exceed_limits(&fields, limits) {
                    reject!(BAD_GATEWAY, "response_trailer_policy_limit");
                }
                Some(fields)
            } else {
                None
            }
        }};
    }
    macro_rules! finish_trailers {
        ($response:expr, $trailers:expr) => {{
            if let Some(trailers) = $trailers {
                $response = crate::response_fields::append_trailers(
                    $response,
                    trailers,
                    limits.max_headers,
                    limits.max_header_bytes,
                );
            }
        }};
    }
    macro_rules! prepare_substitution {
        ($response:expr, $upstream:expr) => {{
            if let Some(policy) = substitution.filter(|policy| policy.applies(&$response)) {
                let mut evaluation = policy
                    .needs_evaluation()
                    .then(|| response_evaluation!($response.status(), $upstream));
                match policy.prepare(evaluation.as_mut(), head) {
                    Ok(prepared) => prepared,
                    Err(()) => reject!(BAD_GATEWAY, "substitution_expansion_limit"),
                }
            } else {
                None
            }
        }};
    }
    macro_rules! substitute {
        ($response:expr, $prepared:expr) => {{
            if let Some(prepared) = $prepared {
                prepared.apply(&mut $response, head, limits.max_body_bytes);
                true
            } else {
                false
            }
        }};
    }
    macro_rules! process_ssi {
        ($response:expr) => {{
            if let Some(policy) = ssi.filter(|policy| policy.applies(&$response)) {
                policy.apply(&mut $response, includes.take(), head, limits.max_body_bytes);
                true
            } else {
                false
            }
        }};
    }
    macro_rules! finish_local {
        ($response:expr, $sent_response:expr, $status:ident, $reason:literal) => {{
            let mut response = $response;
            apply_navigation_status(&navigation, &mut response, $sent_response);
            if let Some(expiry) = &route.http_policy.expires {
                expiry.apply(&mut response);
            }
            let prepared_headers = prepare_headers!(response.status(), None);
            if headers.is_some_and(|policy| {
                policy
                    .finish_response(&mut response, prepared_headers.as_ref())
                    .is_err()
            }) || headers_exceed_limits(response.headers(), limits)
            {
                reject!($status, $reason);
            }
            response
                .headers_mut()
                .insert(X_REQUEST_ID, request_id_header.clone());
            *response.version_mut() = inbound_version;
            let added = apply_additions!(response);
            let prepared = prepare_substitution!(response, None);
            let substituted = substitute!(response, prepared);
            let included = process_ssi!(response);
            let trailers = prepare_trailers!(response.status(), None);
            if let Some((policy, choice)) = compression {
                response = policy.apply(choice, response, &slot, head);
            }
            if added || substituted || included {
                representation.protect_output(response.headers_mut(), added);
            }
            if crate::response_fields::accepts_trailers(response.status()) {
                finish_trailers!(response, trailers);
            }
            let completion = crate::content::Completion {
                event,
                started,
                slot,
                logger: state.logger.clone(),
            };
            return DispatchResult::Response(completion.wrap(response, limits, deadline));
        }};
    }
    macro_rules! send_cached {
        ($response:expr) => {{
            let mut response = $response;
            if let Some(visibility) = upstream_visibility {
                visibility.filter(response.headers_mut(), route.application.is_some(), grpc);
            }
            finish_local!(response, true, BAD_GATEWAY, "cache_header_policy_limit")
        }};
    }
    if let Some(handler) = &route.content {
        let mut evaluation = handler.needs_evaluation().then(|| {
            evaluation!(
                req.uri(),
                original_uri.as_ref().unwrap_or_else(|| req.uri()),
                route
            )
        });
        let Ok(outcome) = tokio::time::timeout_at(
            deadline,
            handler.response(
                &req,
                route,
                compression.filter(|_| !representation.whole_input),
                evaluation.as_mut(),
                !child_scope
                    .as_ref()
                    .is_some_and(crate::subrequest::Scope::is_child),
            ),
        )
        .await
        else {
            reject!(GATEWAY_TIMEOUT, "content_deadline");
        };
        let mut response = match outcome {
            crate::content::Outcome::Response(response) => response,
            crate::content::Outcome::Navigate(cause, destination) => {
                let global = slot.global();
                drop(slot);
                navigate!(req, cause, destination, global);
            }
        };
        let mut sent_response = matches!(handler.as_ref(), crate::content::Handler::Direct(_))
            && !response.status().is_redirection()
            && response
                .headers()
                .get(CONTENT_LENGTH)
                .is_some_and(|length| length.as_bytes() != b"0");
        if let Some(page) = (!grpc && websocket.is_none())
            .then(|| navigation.error_page(route, response.status()))
            .flatten()
        {
            drop(response);
            response = error_page!(page, req, true);
            sent_response = false;
        }
        finish_local!(
            response,
            sent_response,
            INTERNAL_SERVER_ERROR,
            "content_header_limit"
        );
    }
    if let Some(profile) = &route.memcached {
        if grpc
            || websocket.is_some()
            || !matches!(*req.method(), hyper::Method::GET | hyper::Method::HEAD)
        {
            reject!(METHOD_NOT_ALLOWED, "memcached_method");
        }
        let mut evaluation = evaluation!(
            req.uri(),
            original_uri.as_ref().unwrap_or_else(|| req.uri()),
            route
        );
        let Ok(raw_key) = profile.key.evaluate(&mut evaluation) else {
            reject!(INTERNAL_SERVER_ERROR, "memcached_key_expression");
        };
        if raw_key.is_empty() {
            reject!(INTERNAL_SERVER_ERROR, "memcached_key_empty");
        }
        let Some(key) = crate::memcached::Key::new(&raw_key) else {
            reject!(BAD_REQUEST, "memcached_key_limit");
        };
        let retrieval = crate::memcached::Retrieval {
            pool: &state.pool,
            generation: &generation,
            route,
            quotas: &state.upstream_buffers,
            client: client_peer,
            deadline,
        };
        let mut response = match retrieval.get(profile, &key, &mut event).await {
            Ok(reply) => reply.response(
                req.method(),
                route
                    .http_policy
                    .default_type
                    .as_ref()
                    .and_then(crate::config_compiler::DefaultType::value),
            ),
            Err(failure) => {
                let (status, reason) = failure.response();
                return DispatchResult::Response(record_error(
                    &state,
                    &request_id_header,
                    event,
                    started,
                    status,
                    reason,
                ));
            }
        };
        let mut sent_response = response.status().is_success();
        if let Some(page) = navigation.error_page(route, response.status()) {
            drop(response);
            response = error_page!(page, req, true);
            sent_response = false;
        }
        finish_local!(
            response,
            sent_response,
            BAD_GATEWAY,
            "memcached_header_limit"
        );
    }
    let cache =
        (cfg!(feature = "web") && route.cache.is_some()).then(|| &generation.caches[&route.id]);
    let mut fill = None;
    let mut invalidate = None;
    if let Some(cache) = cache {
        let authority = req
            .uri()
            .authority()
            .map(|value| value.as_str())
            .or_else(|| {
                req.headers()
                    .get(HOST)
                    .and_then(|value| value.to_str().ok())
            })
            .expect("validated request authority");
        invalidate = cache.invalidation(&req, authority, secure);
        use crate::cache::Probe;
        match cache.probe(&req, authority, secure, deadline).await {
            Probe::Hit(response) => {
                state
                    .logger
                    .metrics
                    .cache_hits
                    .fetch_add(1, Ordering::Relaxed);
                if response
                    .headers()
                    .get("cache-status")
                    .is_some_and(|value| value == "Cauce; hit; ttl=0")
                {
                    state
                        .logger
                        .metrics
                        .cache_stale
                        .fetch_add(1, Ordering::Relaxed);
                }
                send_cached!(response);
            }
            Probe::Background(response, fill) => {
                state
                    .logger
                    .metrics
                    .cache_hits
                    .fetch_add(1, Ordering::Relaxed);
                state
                    .logger
                    .metrics
                    .cache_stale
                    .fetch_add(1, Ordering::Relaxed);
                if !grpc {
                    let mut request = Request::new(body::full(""));
                    *request.method_mut() = hyper::Method::GET;
                    *request.uri_mut() = req.uri().clone();
                    *request.headers_mut() = req.headers().clone();
                    if is_h3 && route.application.is_none() {
                        request.headers_mut().remove(CONTENT_LENGTH);
                    }
                    Revalidation {
                        request,
                        origin_headers: OriginHeaders {
                            forward_chain: identity
                                .as_ref()
                                .and_then(|value| value.forwarded.clone())
                                .or_else(|| peer.clone()),
                            secure,
                            trace: trace.clone(),
                            request_id: new_request_id(),
                        },
                        client: client_peer,
                        route_id: route.id.clone(),
                        fill,
                    }
                    .start(state.clone(), generation.clone());
                }
                send_cached!(response);
            }
            Probe::Fill(ticket) => {
                state
                    .logger
                    .metrics
                    .cache_misses
                    .fetch_add(1, Ordering::Relaxed);
                fill = Some(ticket);
            }
            Probe::Bypass => {
                state
                    .logger
                    .metrics
                    .cache_bypasses
                    .fetch_add(1, Ordering::Relaxed);
            }
            Probe::OnlyIfCached => reject!(GATEWAY_TIMEOUT, "cache_only_miss"),
            Probe::Deadline => reject!(GATEWAY_TIMEOUT, "cache_wait_deadline"),
        }
    }
    let revalidating = fill.as_ref().is_some_and(|fill| {
        fill.conditional(req.headers_mut(), upstream_policy.cache_revalidation)
    });
    macro_rules! stale_on_error {
        ($status:expr) => {
            if tokio::time::Instant::now() < deadline {
                if let Some(response) = fill.as_ref().and_then(|fill| fill.stale_on_error($status))
                {
                    state
                        .logger
                        .metrics
                        .cache_hits
                        .fetch_add(1, Ordering::Relaxed);
                    state
                        .logger
                        .metrics
                        .cache_stale
                        .fetch_add(1, Ordering::Relaxed);
                    send_cached!(response);
                }
            }
        };
    }
    macro_rules! gateway_page {
        ($status:expr, $source:expr, $can_preserve_body:expr) => {{
            if !grpc && websocket.is_none() {
                if let Some(page) = navigation.error_page(route, $status) {
                    let response = error_page!(page, $source, $can_preserve_body);
                    finish_local!(
                        response,
                        false,
                        BAD_GATEWAY,
                        "error_page_header_policy_limit"
                    );
                }
            }
        }};
    }
    let mut endpoint = match generation.select(route, client_peer) {
        Some(e) => e,
        None => {
            stale_on_error!(StatusCode::SERVICE_UNAVAILABLE);
            gateway_page!(
                StatusCode::SERVICE_UNAVAILABLE,
                req,
                mirrored_body.is_none()
            );
            reject!(SERVICE_UNAVAILABLE, "no_healthy_upstream");
        }
    };
    diagnostics::emit("route_selected", || {
        serde_json::json!({
            "request_id": id, "route": route.id, "endpoint": endpoint.config.id,
            "downstream": downstream,
        })
    });
    if let Some(event) = &mut event {
        event.upstream_id = Some(endpoint.config.id.clone());
    }
    let buffered_upload = if mirrored_body.is_some() {
        mirrored_body
    } else if let Some(buffer) = upstream_policy
        .request_buffer
        .filter(|_| !grpc && websocket.is_none() && !req.body().is_end_stream())
    {
        let length = match crate::application::length(&req) {
            Ok(length) => length,
            Err(_) => reject!(BAD_REQUEST, "invalid_buffered_length"),
        };
        use crate::upstream_buffer::{Error, Replay};
        match Replay::capture(
            req.body_mut(),
            length,
            buffer,
            &state.upstream_buffers,
            upstream_policy.write_idle,
            deadline,
        )
        .await
        {
            Ok(replay) => {
                req.headers_mut().remove(TRANSFER_ENCODING);
                req.headers_mut().remove(hyper::header::TRAILER);
                req.headers_mut()
                    .insert(CONTENT_LENGTH, HeaderValue::from(replay.len));
                Some(replay)
            }
            Err(Error::Limit) => reject!(PAYLOAD_TOO_LARGE, "request_buffer_limit"),
            Err(Error::Capacity) => reject!(SERVICE_UNAVAILABLE, "request_buffer_capacity"),
            Err(Error::Timeout) => reject!(REQUEST_TIMEOUT, "request_buffer_timeout"),
            Err(Error::Framing) => reject!(BAD_REQUEST, "request_buffer_framing"),
            Err(Error::Storage) => reject!(SERVICE_UNAVAILABLE, "request_spool_failed"),
        }
    } else {
        None
    };
    let application = if cfg!(feature = "application") && route.application.is_some() {
        let route = &generation.applications[&route.id];
        let length = match crate::application::length(&req) {
            Ok(length) => length,
            Err(_) => reject!(BAD_REQUEST, "invalid_application_length"),
        };
        if length.is_none() && route.settings.request_buffer_bytes.is_none() {
            reject!(LENGTH_REQUIRED, "application_length_required");
        }
        let authority = req
            .uri()
            .authority()
            .cloned()
            .or_else(|| req.headers().get(HOST)?.to_str().ok()?.parse().ok());
        let Some(authority) = authority else {
            reject!(BAD_REQUEST, "invalid_application_authority");
        };
        Some((route, length, authority))
    } else {
        None
    };
    let upstream_h2 = endpoint.config.protocol == UpstreamProtocol::Http2;
    if grpc && !upstream_h2 {
        reject!(BAD_GATEWAY, "grpc_upstream_requires_http2");
    }
    if websocket.is_some() && (upstream_h2 || application.is_some()) {
        reject!(NOT_IMPLEMENTED, "websocket_requires_http1_upstream");
    }
    diagnostics::emit("upstream_acquire_started", || {
        serde_json::json!({
            "request_id": id, "endpoint": endpoint.config.id,
            "remaining_us": deadline.saturating_duration_since(tokio::time::Instant::now()).as_micros() as u64,
            "acquire_ms": upstream_policy.acquire.as_millis(),
        })
    });
    let mut acquired = tokio::time::timeout_at(
        deadline,
        state.pool.acquire_with(
            generation.clone(),
            endpoint.clone(),
            event.is_some(),
            upstream_policy,
        ),
    )
    .await;
    let mut attempt_number = 1;
    if route.connect_retry.is_some()
        && acquired
            .as_ref()
            .is_ok_and(|result| result.as_ref().is_err_and(crate::pool::is_connect_failure))
        && !grpc
        && websocket.is_none()
        && crate::resilience::BeforeTransmission.can_fail_over(
            req.method(),
            buffered_upload.is_some() || req.body().is_end_stream(),
            deadline,
        )
    {
        if let Some((alternate, _permit)) = generation
            .select_other(route, client_peer, &endpoint)
            .and_then(|alternate| {
                generation.retry_budgets[&route.id]
                    .take()
                    .map(|permit| (alternate, permit))
            })
        {
            if let Some(event) = &mut event {
                event.attempts.push(Attempt {
                    number: 1,
                    outcome: "upstream_connect_retry",
                    connection_id: None,
                    reused: None,
                    pool_wait_ms: None,
                    connect_gate_ms: None,
                    dns_ms: None,
                    tcp_ms: None,
                    tls_ms: None,
                    headers_ms: None,
                });
                event.upstream_id = Some(alternate.config.id.clone());
            }
            attempt_number = 2;
            endpoint = alternate;
            acquired = tokio::time::timeout_at(
                deadline,
                state.pool.acquire_with(
                    generation.clone(),
                    endpoint.clone(),
                    event.is_some(),
                    upstream_policy,
                ),
            )
            .await;
        }
    }
    let (mut lease, attempt) = match acquired {
        Ok(Ok(pair)) => pair,
        failure => {
            diagnostics::emit("upstream_acquire_failed", || {
                serde_json::json!({
                    "request_id": id, "endpoint": endpoint.config.id,
                    "error": match &failure {
                        Ok(Err(error)) => diagnostics::chain(error.as_ref()),
                        Err(error) => diagnostics::chain(error),
                        Ok(Ok(_)) => unreachable!(),
                    },
                })
            });
            let reason = match failure {
                Err(_) => "request_deadline",
                Ok(Err(error)) => match error.to_string().as_str() {
                    "pool_capacity_timeout" => "pool_capacity_timeout",
                    "connect_capacity_timeout" => "connect_capacity_timeout",
                    "dns_timeout" => "dns_timeout",
                    "upstream_circuit_open" => "upstream_circuit_open",
                    "dns_no_answers" => "dns_no_answers",
                    "tcp_connect_timeout" => "tcp_connect_timeout",
                    "unix_connect_timeout" => "unix_connect_timeout",
                    "tls_handshake_timeout" => "tls_handshake_timeout",
                    "tls_handshake_error" => "tls_handshake_error",
                    _ => "upstream_connect_error",
                },
                _ => unreachable!(),
            };
            if let Some(event) = &mut event {
                event.attempts.push(Attempt {
                    number: attempt_number,
                    outcome: reason,
                    connection_id: None,
                    reused: None,
                    pool_wait_ms: None,
                    connect_gate_ms: None,
                    dns_ms: None,
                    tcp_ms: None,
                    tls_ms: None,
                    headers_ms: None,
                });
            }
            let status = if [
                "pool_capacity_timeout",
                "connect_capacity_timeout",
                "upstream_circuit_open",
            ]
            .contains(&reason)
            {
                StatusCode::SERVICE_UNAVAILABLE
            } else if reason.ends_with("timeout") || reason == "request_deadline" {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            if grpc && reason == "request_deadline" {
                return DispatchResult::Response(record_grpc_deadline(
                    &state,
                    &request_id_header,
                    event,
                    started,
                ));
            }
            stale_on_error!(status);
            gateway_page!(status, req, buffered_upload.is_none());
            return DispatchResult::Response(record_error(
                &state,
                &request_id_header,
                event,
                started,
                status,
                reason,
            ));
        }
    };
    diagnostics::emit("upstream_lease_acquired", || {
        serde_json::json!({
            "request_id": id, "connection": lease.connection_id(), "endpoint": endpoint.config.id,
        })
    });
    lease.arm_deadline(hard_deadline);
    if let Some(event) = &mut event {
        event.attempts.extend(attempt.map(|mut attempt| {
            attempt.number = attempt_number;
            attempt
        }));
    }
    let request_edits =
        if let Some(policy) = headers.filter(|policy| policy.request_set_expression.is_some()) {
            match policy.prepare_request(&mut evaluation!(
                req.uri(),
                original_uri.as_ref().unwrap_or_else(|| req.uri()),
                route
            )) {
                Ok(edits) => Some(edits),
                Err(()) => reject!(BAD_REQUEST, "invalid_upstream_request_header_expression"),
            }
        } else {
            None
        };
    let may_intercept =
        route.http_policy.intercept_errors == Some(true) && route.http_policy.error_pages.is_some();
    let trust_redirect = route.http_policy.trust_upstream_redirect == Some(true);
    let terminal_request = (!grpc
        && websocket.is_none()
        && (route.http_policy.error_pages.is_some() || trust_redirect))
        .then(|| {
            let mut seed = Request::new(http_body_util::Empty::<Bytes>::new());
            *seed.method_mut() = req.method().clone();
            *seed.uri_mut() = req.uri().clone();
            *seed.version_mut() = req.version();
            *seed.headers_mut() = req.headers().clone();
            (
                request_without_body(seed, false),
                req.body().is_end_stream(),
            )
        });
    let preserve = terminal_request.is_some();
    let forward_chain = if preserve {
        identity
            .as_ref()
            .and_then(|value| value.forwarded.clone())
            .or_else(|| peer.clone())
    } else {
        identity
            .as_mut()
            .and_then(|value| value.forwarded.take())
            .or_else(|| peer.take())
    };
    OriginHeaders {
        forward_chain,
        secure,
        trace: if preserve {
            trace.clone()
        } else {
            trace.take()
        },
        request_id: request_id_header.clone(),
    }
    .apply(&mut req, &endpoint);
    if is_h3 && application.is_none() && buffered_upload.is_none() {
        // The receive adapter verifies the declared length at end of stream.
        // Keep HTTP/1.1 uploads chunked so Hyper cannot stop before that check.
        req.headers_mut().remove(CONTENT_LENGTH);
    }
    if websocket.is_some() {
        req.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("upgrade"));
        req.headers_mut()
            .insert("upgrade", HeaderValue::from_static("websocket"));
        // Extensions aren't negotiated by this increment; endpoints use base RFC6455 frames.
        req.headers_mut().remove("sec-websocket-extensions");
        req.headers_mut().remove(CONTENT_LENGTH);
    }
    if grpc {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return DispatchResult::Response(record_grpc_deadline(
                &state,
                &request_id_header,
                event,
                started,
            ));
        }
        req.headers_mut().insert(
            "grpc-timeout",
            HeaderValue::from_str(&remaining_grpc_timeout(remaining)).unwrap(),
        );
        req.headers_mut()
            .insert("te", HeaderValue::from_static("trailers"));
    }
    let changed = headers.is_some_and(|policy| policy.request.apply(req.headers_mut()));
    let has_dynamic_edits = request_edits.is_some();
    if let Some(edits) = request_edits {
        for (name, value) in edits {
            if value.is_empty() {
                req.headers_mut().remove(name);
            } else {
                req.headers_mut().insert(name.clone(), value);
            }
        }
    }
    if (changed || has_dynamic_edits) && headers_exceed_limits(req.headers(), limits) {
        reject!(REQUEST_HEADER_FIELDS_TOO_LARGE, "header_policy_limit");
    }
    let uploaded = Arc::new(AtomicBool::new(false));
    let upload_error = Arc::new(AtomicU8::new(0));
    let request_bytes = Arc::new(AtomicU64::new(0));
    let exchange = diagnostics::enabled().then(|| diagnostics::Exchange {
        request_id: Arc::from(id),
        downstream,
        upstream: lease.connection_id(),
    });
    let upload_guard = lease.upload_guard();
    let upstream_req = req.map(|b| {
        if let Some(replay) = buffered_upload.as_ref() {
            return body::upload(
                replay.body(&state.upstream_buffers, deadline),
                limits,
                deadline,
                upstream_policy.write_idle,
                body::UploadState {
                    count: request_bytes.clone(),
                    done: uploaded.clone(),
                    error: upload_error.clone(),
                    upload_guard,
                    request_slot: slot.clone(),
                    exchange: exchange.clone(),
                },
            );
        }
        if websocket.is_some() || (upstream_h2 && b.is_end_stream()) {
            uploaded.store(true, Ordering::Release);
            if let Some(exchange) = &exchange {
                exchange.stage("upstream_upload_handoff", "empty");
            }
            return body::full("");
        }
        body::upload(
            b,
            limits,
            deadline,
            upstream_policy.write_idle,
            body::UploadState {
                count: request_bytes.clone(),
                done: uploaded.clone(),
                error: upload_error.clone(),
                upload_guard,
                request_slot: slot.clone(),
                exchange: exchange.clone(),
            },
        )
    });
    let headers_at = Instant::now();
    let header_start = tokio::time::Instant::now();
    let header_deadline = upstream_policy.header_deadline(header_start, deadline);
    let response = tokio::time::timeout_at(header_deadline, async {
        if let Some((route, length, authority)) = &application {
            let context = crate::application::Contextual {
                route,
                authority,
                client: client_peer,
                secure,
                length: *length,
                buffers: generation
                    .application_buffers
                    .as_ref()
                    .expect("application buffer budget"),
                limits,
                policy: upstream_policy,
                upload_error: &upload_error,
            };
            lease
                .application_request(upstream_req, context)
                .await
                .map(|res| res.map(OriginBody::Application))
        } else if upstream_policy.lab_fast
            && lease.has_fast_socket()
            && uploaded.load(Ordering::Acquire)
            && crate::fast_upstream::accepts(&upstream_req)
            && crate::fast_upstream::head_fits(&upstream_req, limits)
        {
            lease
                .fast_request(upstream_req, limits, exchange.as_ref())
                .await
                .map(|r| r.map(OriginBody::Fast))
        } else {
            lease
                .send_request(upstream_req, exchange.as_ref())
                .await
                .map(|res| res.map(OriginBody::Http))
                .map_err(anyhow::Error::from)
        }
    })
    .await;
    let mut response = match response {
        Ok(Ok(r)) => r,
        other => {
            diagnostics::emit("upstream_headers_failed", || {
                serde_json::json!({
                    "request_id": id, "connection": lease.connection_id(),
                    "budget_us": header_deadline.duration_since(header_start).as_micros() as u64,
                    "error": match &other {
                        Ok(Err(error)) => diagnostics::chain(error.as_ref()),
                        Err(error) => diagnostics::chain(error),
                        Ok(Ok(_)) => unreachable!(),
                    },
                })
            });
            let client_error = upload_error.load(Ordering::Acquire);
            if let Some(event) = &mut event {
                event.request_bytes = request_bytes.load(Ordering::Relaxed);
            }
            if grpc && (tokio::time::Instant::now() >= deadline || client_error == 2) {
                if let Some(attempt) = event.as_mut().and_then(|e| e.attempts.last_mut()) {
                    attempt.outcome = "request_deadline";
                }
                return DispatchResult::Response(record_grpc_deadline(
                    &state,
                    &request_id_header,
                    event,
                    started,
                ));
            }
            if client_error != 0 {
                let (status, reason) = match client_error {
                    2 => (StatusCode::REQUEST_TIMEOUT, "request_body_timeout"),
                    3 => (StatusCode::PAYLOAD_TOO_LARGE, "request_body_limit"),
                    5 => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "application_buffer_capacity",
                    ),
                    6 => (
                        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                        "application_params_limit",
                    ),
                    _ => (StatusCode::BAD_REQUEST, "request_body_error"),
                };
                if let Some(attempt) = event.as_mut().and_then(|e| e.attempts.last_mut()) {
                    attempt.outcome = reason;
                }
                return DispatchResult::Response(record_error(
                    &state,
                    &request_id_header,
                    event,
                    started,
                    status,
                    reason,
                ));
            }
            if uploaded.load(Ordering::Acquire) {
                lease.health_result(false);
                if !upstream_h2 {
                    state.pool.mark_failed(&endpoint);
                }
            }
            if let Some(attempt) = event.as_mut().and_then(|e| e.attempts.last_mut()) {
                attempt.outcome = "headers_failed";
            }
            let idle_error = other
                .as_ref()
                .ok()
                .and_then(|result| result.as_ref().err())
                .and_then(crate::upstream_policy::io_timeout);
            let timed_out = other.is_err() || idle_error.is_some();
            let status = if timed_out {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            stale_on_error!(status);
            if let Some((seed, empty_upload)) = terminal_request {
                drop(lease);
                drop(fill);
                gateway_page!(status, seed, empty_upload);
            }
            return DispatchResult::Response(record_error(
                &state,
                &request_id_header,
                event,
                started,
                status,
                if timed_out {
                    idle_error.unwrap_or("headers_timeout")
                } else {
                    "upstream_headers_error"
                },
            ));
        }
    };
    if let Some(exchange) = &exchange {
        exchange.stage("upstream_response_headers", "parsed");
    }
    if let Some(event) = &mut event {
        if let Some(attempt) = event.attempts.last_mut() {
            attempt.headers_ms = Some(ms(headers_at));
        }
        event.status = response.status().as_u16();
    }
    if invalid_framing(response.headers()) || headers_exceed_limits(response.headers(), limits) {
        reject!(BAD_GATEWAY, "invalid_upstream_headers");
    }
    let is_outlier = endpoint.config.resilience.as_ref().is_some_and(|settings| {
        settings.eject_on_gateway_status && matches!(response.status().as_u16(), 502..=504)
    });
    lease.health_result(!is_outlier);
    if let Some((seed, empty_upload)) = terminal_request {
        let mut redirect_headers = response.headers().get_all(&X_ACCEL_REDIRECT).iter();
        if let Some(target) = redirect_headers.next().filter(|_| trust_redirect) {
            let Some(destination) = target
                .to_str()
                .ok()
                .and_then(|text| crate::execution::Destination::try_from(text.to_owned()).ok())
                .filter(|_| redirect_headers.next().is_none())
            else {
                reject!(NOT_FOUND, "invalid_upstream_redirect");
            };
            let as_get = matches!(&destination, crate::execution::Destination::Path(_));
            if !as_get && !empty_upload {
                reject!(BAD_GATEWAY, "upstream_redirect_body_already_sent");
            }
            drop(response);
            drop(lease);
            drop(fill);
            let global = slot.global();
            drop(slot);
            navigate!(
                request_without_body(seed, as_get),
                crate::execution::Transition::Upstream,
                destination,
                global
            );
        }
        if may_intercept
            && (response.status().is_client_error() || response.status().is_server_error())
        {
            if let Some(page) = navigation.error_page(route, response.status()) {
                drop(response);
                drop(lease);
                drop(fill);
                let response = error_page!(page, seed, empty_upload);
                finish_local!(
                    response,
                    false,
                    BAD_GATEWAY,
                    "error_page_header_policy_limit"
                );
            }
        }
    }
    strip_upstream_controls(response.headers_mut());
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(handshake) = websocket else {
            reject!(BAD_GATEWAY, "unexpected_upgrade");
        };
        if !handshake.validate(&response) {
            reject!(BAD_GATEWAY, "invalid_websocket_response");
        }
        let upstream_upgrade = hyper::upgrade::on(&mut response);
        strip_hop(response.headers_mut());
        if let Some(visibility) = upstream_visibility {
            visibility.filter(response.headers_mut(), false, false);
        }
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("upgrade"));
        response
            .headers_mut()
            .insert("upgrade", HeaderValue::from_static("websocket"));
        let tunnel = crate::websocket::Tunnel {
            downstream: downstream_upgrade.unwrap(),
            upstream: upstream_upgrade,
            completion: Completion {
                event: event.clone(),
                started,
                headers_at: Instant::now(),
                logger: state.logger.clone(),
                lease: Some(lease),
                _request_slot: slot,
                uploaded,
                request_bytes,
                exchange,
            },
            client_slot,
            handshake_deadline: header_deadline,
            idle: Duration::from_millis(limits.stream_idle_ms),
            max_age: Duration::from_millis(limits.websocket_max_ms),
        };
        if !state.tunnels.spawn(tunnel.run()) {
            reject!(SERVICE_UNAVAILABLE, "draining");
        }
        response
            .headers_mut()
            .insert(X_REQUEST_ID, request_id_header);
        return DispatchResult::Response(response.map(|_| body::full("")));
    }
    strip_hop(response.headers_mut());
    if let (Some(cache), Some(family)) = (cache, invalidate) {
        if response.status().is_success() || response.status().is_redirection() {
            cache.invalidate(&family).await;
        }
    }
    if response.status().is_server_error() {
        stale_on_error!(response.status());
    }
    if revalidating && response.status() == StatusCode::NOT_MODIFIED {
        let ticket = fill.take().expect("revalidating cache fill");
        if let Some(cached) = ticket.refreshed(response.headers()).await {
            lease.complete(uploaded.load(Ordering::Acquire));
            send_cached!(cached);
        }
        reject!(BAD_GATEWAY, "invalid_cache_revalidation");
    }
    let capturing = if let Some(ticket) = fill.take() {
        let capture = ticket
            .capture(
                response.status(),
                response.headers(),
                response.body().is_end_stream(),
            )
            .await;
        response.headers_mut().insert(
            "cache-status",
            HeaderValue::from_static("Cauce; fwd=uri-miss"),
        );
        capture
    } else {
        if cache.is_some() {
            response.headers_mut().insert(
                "cache-status",
                HeaderValue::from_static("Cauce; fwd=bypass"),
            );
        }
        None
    };
    let upstream_status = response.status();
    if observe_child_upstream {
        let origin = crate::subrequest::Upstream {
            address: lease.peer_address().map_or_else(
                || endpoint.config.address.clone(),
                |address| address.to_string(),
            ),
            status: upstream_status,
            headers: response.headers().clone(),
        };
        response.extensions_mut().insert(origin);
    }
    if let Some(visibility) = upstream_visibility {
        visibility.filter(response.headers_mut(), application.is_some(), grpc);
    }
    *response.status_mut() = navigation.response_status(upstream_status, true);
    *response.version_mut() = inbound_version;
    response
        .headers_mut()
        .insert(X_REQUEST_ID, request_id_header.clone());
    if let Some(expiry) = &route.http_policy.expires {
        expiry.apply(&mut response);
    }
    let upstream_address = dynamic_response.then(|| {
        lease.peer_address().map_or_else(
            || {
                endpoint
                    .config
                    .address
                    .strip_prefix("unix:")
                    .map_or_else(String::new, |_| endpoint.config.address.clone())
            },
            |address| address.to_string(),
        )
    });
    let upstream_view = upstream_address
        .as_deref()
        .map(|address| (address, upstream_status));
    if let Some(policy) = &route.headers {
        let prepared_headers = prepare_headers!(response.status(), upstream_view);
        if match policy.finish_response(&mut response, prepared_headers.as_ref()) {
            Ok(changed) => changed && headers_exceed_limits(response.headers(), limits),
            Err(()) => true,
        } {
            reject!(BAD_GATEWAY, "upstream_header_policy_limit");
        }
    }
    let trailers = prepare_trailers!(response.status(), upstream_view);
    if response.status() != upstream_status && matches!(response.status().as_u16(), 204 | 205 | 304)
    {
        let (mut parts, origin) = response.into_parts();
        drop(origin);
        drop(lease);
        drop(capturing);
        for name in [CONTENT_LENGTH, TRANSFER_ENCODING, hyper::header::TRAILER] {
            parts.headers.remove(name);
        }
        let completion = crate::content::Completion {
            event,
            started,
            slot,
            logger: state.logger.clone(),
        };
        return DispatchResult::Response(completion.wrap(
            Response::from_parts(parts, body::full("")),
            limits,
            deadline,
        ));
    }
    if let Some(buffer) = upstream_policy.response_buffer.filter(|_| {
        !grpc
            && !head
            && !response.body().is_end_stream()
            && !response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| {
                    value
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .eq_ignore_ascii_case("text/event-stream")
                })
    }) {
        use crate::upstream_buffer::{Error, Replay, ResponseBuffer};
        match buffer {
            ResponseBuffer::Capture(buffer) => {
                let (mut parts, origin) = response.into_parts();
                let expected = parts
                    .headers
                    .get(CONTENT_LENGTH)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse().ok());
                let buffered = Replay::capture(
                    &mut origin.into_pipe(),
                    expected,
                    buffer,
                    &state.upstream_buffers,
                    upstream_policy.read_idle,
                    deadline,
                )
                .await;
                let replay = match buffered {
                    Ok(replay) => replay,
                    Err(Error::Limit) => reject!(BAD_GATEWAY, "response_buffer_limit"),
                    Err(Error::Capacity) => {
                        reject!(SERVICE_UNAVAILABLE, "response_buffer_capacity")
                    }
                    Err(Error::Timeout) => reject!(GATEWAY_TIMEOUT, "response_buffer_timeout"),
                    Err(Error::Framing) => reject!(BAD_GATEWAY, "response_buffer_framing"),
                    Err(Error::Storage) => reject!(SERVICE_UNAVAILABLE, "response_spool_failed"),
                };
                parts.headers.remove(hyper::header::TRAILER);
                parts
                    .headers
                    .insert(CONTENT_LENGTH, HeaderValue::from(replay.len));
                response = Response::from_parts(parts, OriginBody::Buffered(replay));
            }
            ResponseBuffer::Progressive(progressive) => {
                let (parts, mut origin) = response.into_parts();
                let paused = match &mut origin {
                    OriginBody::Application(body) => body.take_read_pause(),
                    _ => None,
                };
                let pipe = match progressive.start(
                    origin.into_pipe(),
                    &state.upstream_buffers,
                    upstream_policy.read_idle,
                    deadline,
                    paused,
                ) {
                    Ok(pipe) => pipe,
                    Err(_) => reject!(SERVICE_UNAVAILABLE, "response_buffer_capacity"),
                };
                response = Response::from_parts(parts, OriginBody::Progressive(pipe));
            }
        }
    }
    let mut lease = Some(lease);
    if matches!(response.body(), OriginBody::Buffered(_))
        && uploaded.load(Ordering::Acquire)
        && lease
            .as_ref()
            .is_some_and(|lease| lease.finite_response_can_retire())
    {
        // The origin has ended and validated framing, while the downstream
        // still owns its request slot and independently retained response.
        lease
            .take()
            .expect("captured response lease")
            .complete(true);
    }
    let prepared = prepare_substitution!(response, upstream_view);
    let compression_slot = compression.map(|_| slot.clone());
    let completion = Completion {
        event,
        started,
        headers_at: Instant::now(),
        logger: state.logger.clone(),
        lease,
        _request_slot: slot,
        uploaded,
        request_bytes,
        exchange,
    };
    let mut response = response.map(|body| match body {
        OriginBody::Fast(body) => body::download(
            body,
            limits,
            deadline,
            upstream_policy.read_idle,
            completion,
            false,
            upstream_visibility.cloned(),
        ),
        OriginBody::Http(body) => body::download(
            body,
            limits,
            deadline,
            upstream_policy.read_idle,
            completion,
            grpc,
            upstream_visibility.cloned(),
        ),
        OriginBody::Application(body) => body::download(
            body,
            limits,
            deadline,
            upstream_policy.read_idle,
            completion,
            false,
            None,
        ),
        OriginBody::Progressive(body) => body::download(
            body,
            limits,
            deadline,
            Duration::from_millis(limits.stream_idle_ms),
            completion,
            false,
            upstream_visibility
                .filter(|_| application.is_none())
                .cloned(),
        ),
        OriginBody::Buffered(replay) => body::download(
            replay.body(&state.upstream_buffers, deadline),
            limits,
            deadline,
            upstream_policy.read_idle,
            completion,
            false,
            None,
        ),
    });
    if let Some(capture) = capturing {
        response = response.map(|body| capture.wrap(body));
    }
    let added = apply_additions!(response);
    let substituted = substitute!(response, prepared);
    let included = process_ssi!(response);
    response = match (compression, compression_slot) {
        (Some((policy, choice)), Some(slot)) => policy.apply(choice, response, &slot, head),
        _ => response,
    };
    if added || substituted || included {
        representation.protect_output(response.headers_mut(), added);
    }
    if crate::response_fields::accepts_trailers(response.status()) {
        finish_trailers!(response, trailers);
    }
    DispatchResult::Response(response)
}
pub fn admin(req: Request<Incoming>, state: &State) -> Response<ProxyBody> {
    if req.method() != hyper::Method::GET {
        return reply(StatusCode::METHOD_NOT_ALLOWED, "GET required");
    }
    match req.uri().path() {
        "/live" => reply(StatusCode::OK, "live\n"),
        "/ready" => {
            if state.ready.load(Ordering::Acquire) {
                reply(StatusCode::OK, "ready\n")
            } else {
                reply(StatusCode::SERVICE_UNAVAILABLE, "draining\n")
            }
        }
        "/metrics" => {
            let expected = state.admin_token.as_ref().map(|s| format!("Bearer {s}"));
            if expected.is_none()
                || req
                    .headers()
                    .get("authorization")
                    .and_then(|h| h.to_str().ok())
                    != expected.as_deref()
            {
                return reply(StatusCode::FORBIDDEN, "local admin token required\n");
            }
            let generation = state.generation.read().unwrap();
            let prefix = generation.config.name.replace('-', "_");
            let mut text = state.logger.metrics.prometheus(&prefix);
            #[cfg(feature = "acme")]
            if let Some(acme) = &state.acme {
                text.push_str(&format!(
                    "{prefix}_acme_next_expiration_timestamp_seconds {}\n",
                    acme.next_expiration()
                ));
            }
            text.push_str(&format!("{prefix}_upstream_connections_in_use {}\n{prefix}_upstream_connections_idle {}\n{prefix}_request_slots_available {}\n{prefix}_config_version {}\n",
                generation.config.limits.connections - state.pool.available(), state.pool.idle_count(), state.requests.available_permits(), generation.version));
            text.push_str(&format!("# TYPE {prefix}_clients_active gauge\n{prefix}_clients_active {}\n# TYPE {prefix}_requests_active gauge\n{prefix}_requests_active {}\n",
                generation.config.limits.clients - state.clients.available_permits(),
                generation.config.limits.requests - state.requests.available_permits()));
            let mut response = Response::new(body::full(text));
            response.headers_mut().insert(
                "content-type",
                HeaderValue::from_static("text/plain; version=0.0.4"),
            );
            response
        }
        _ => reply(StatusCode::NOT_FOUND, "not found\n"),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn origin_target_preserves_path_and_query_bytes() {
        for (input, expected) in [
            ("/p%2Fq?x=1&x=2", "/p%2Fq?x=1&x=2"),
            ("https://example.test/p%2Fq?x=1&x=2", "/p%2Fq?x=1&x=2"),
            ("https://example.test", "/"),
            ("example.test:443", "/"),
            ("*", "*"),
        ] {
            let mut uri: hyper::Uri = input.parse().unwrap();
            use_origin_form(&mut uri);
            assert_eq!(uri.to_string(), expected);
            assert!(uri.authority().is_none() && uri.scheme().is_none());
        }
    }

    #[test]
    fn rejects_ambiguous_paths() {
        assert!(!normal_path("/api/%2fsecret"));
        assert!(!normal_path("/a/../b"));
    }
    #[test]
    fn percent_encoded_path_filter_is_ascii_case_insensitive() {
        let blocked = [0x2f, 0x5c, 0x2e, 0x25, 0x00, 0x0a, 0x0d];
        for octet in 0..=255 {
            for path in [
                format!("/ok/%{octet:02x}/path"),
                format!("/ok/%{octet:02X}/path"),
            ] {
                assert_eq!(normal_path(&path), !blocked.contains(&octet), "{path}");
            }
        }
        assert!(!normal_path("/ok/%aa%2E"));
        assert!(!normal_path("/ok/%%5C"));
        for path in ["/ok/a%2", "/ok/%%", "/café", "/a.b/.c"] {
            assert!(normal_path(path), "{path}");
        }
    }
    #[test]
    fn framing_and_hop_headers() {
        let mut h = HeaderMap::new();
        h.append(CONNECTION, HeaderValue::from_static("X-Secret, TE"));
        h.append(CONNECTION, HeaderValue::from_static("x-other"));
        h.insert("x-secret", HeaderValue::from_static("value"));
        h.insert("x-other", HeaderValue::from_static("value"));
        h.insert(TE, HeaderValue::from_static("trailers"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=1"));
        strip_hop(&mut h);
        assert!(h.is_empty());
        h.insert(CONTENT_LENGTH, HeaderValue::from_static("2"));
        h.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert!(invalid_framing(&h));
    }
    #[test]
    fn grpc_deadlines_and_trailer_header() {
        assert_eq!(grpc_timeout("1m"), Some(Duration::from_millis(1)));
        assert_eq!(
            grpc_timeout("99999999H"),
            Some(Duration::from_secs(359999996400))
        );
        for invalid in ["", "1", "100000000S", "1s", "-1S", "1.5S", "１２S"] {
            assert_eq!(grpc_timeout(invalid), None, "{invalid}");
        }
        for duration in [
            Duration::from_nanos(1),
            Duration::from_millis(1234),
            Duration::from_secs(3600),
        ] {
            let encoded = remaining_grpc_timeout(duration);
            assert!(encoded.len() <= 9);
            assert!(grpc_timeout(&encoded).unwrap() >= duration);
        }
        let mut headers = HeaderMap::new();
        headers.insert("te", HeaderValue::from_static("trailers"));
        headers.insert("trailer", HeaderValue::from_static("grpc-status"));
        strip_hop(&mut headers);
        assert_eq!(headers["te"], "trailers");
        assert_eq!(headers["trailer"], "grpc-status");
        headers.insert("te", HeaderValue::from_static("gzip, trailers"));
        strip_hop(&mut headers);
        assert!(!headers.contains_key("te"));
    }
}
