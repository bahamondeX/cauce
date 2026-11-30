use bytes::{Buf, BytesMut};
use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

pub(crate) fn listener_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("CAUCE_LAB_HTTP1_HANDOFF").as_deref() == Some(std::ffi::OsStr::new("1"))
    })
}

/// Stop at the first complete head. Retain both the head and any read-ahead
/// so the receiving codec can parse the original stream from its first byte.
pub(crate) async fn read_head<T: AsyncRead + Unpin>(
    mut io: T,
    byte_limit: usize,
    field_limit: usize,
) -> io::Result<PrefixedIo<T>> {
    const BLOCK: usize = 4096;
    const FIELDS: usize = 128;
    let mut prefix = BytesMut::new();
    let mut block = [0; BLOCK];
    while prefix.len() < byte_limit {
        let remaining = (byte_limit - prefix.len()).min(BLOCK);
        let n = io.read(&mut block[..remaining]).await?;
        if n == 0 {
            break;
        }
        prefix.extend_from_slice(&block[..n]);
        let mut fields = [httparse::EMPTY_HEADER; FIELDS];
        let mut request = httparse::Request::new(&mut fields[..field_limit.min(FIELDS)]);
        if !matches!(request.parse(&prefix), Ok(httparse::Status::Partial)) {
            break;
        }
    }
    Ok(PrefixedIo::new(io, prefix))
}

/// Replays the unread bytes from a connection before polling the original IO.
pub(crate) struct PrefixedIo<T> {
    inner: T,
    prefix: BytesMut,
}

impl<T> PrefixedIo<T> {
    pub(crate) fn new(inner: T, prefix: BytesMut) -> Self {
        Self { inner, prefix }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let len = dst.remaining().min(this.prefix.len());
            dst.put_slice(&this.prefix[..len]);
            this.prefix.advance(len);
            if this.prefix.is_empty() {
                this.prefix = BytesMut::new();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, dst)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Incoming, server::conn::http1, service::service_fn, Request, Response};
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn hyper_receives_chunked_body_trailers_and_next_pipelined_request() {
        let (server, mut client) = tokio::io::duplex(4096);
        let prefix = BytesMut::from(&b"POST /upload HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nTrailer: X-Check\r\n\r\n3\r\nabc\r\n0\r\nX-Check: ok\r\n\r\nGET /n"[..]);
        let connection = tokio::spawn(async move {
            let service = service_fn(|request: Request<Incoming>| async move {
                let (parts, body) = request.into_parts();
                let body = body.collect().await.unwrap();
                match parts.uri.path() {
                    "/upload" => {
                        assert_eq!(body.trailers().unwrap()["x-check"], "ok");
                        assert_eq!(body.to_bytes(), "abc");
                    }
                    "/next" => assert!(body.to_bytes().is_empty()),
                    path => panic!("unexpected path {path}"),
                }
                Ok::<_, Infallible>(Response::new(Full::new(bytes::Bytes::from(
                    parts.uri.path().to_owned(),
                ))))
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(PrefixedIo::new(server, prefix)), service)
                .await
                .unwrap();
        });
        client
            .write_all(b"ext HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut output = Vec::new();
        client.read_to_end(&mut output).await.unwrap();
        connection.await.unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("HTTP/1.1 200 OK").count(), 2);
        assert!(output.contains("\r\n\r\n/uploadHTTP/1.1 200 OK"));
        assert!(output.ends_with("\r\n\r\n/next"));
    }
}

pub(crate) fn direct_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("CAUCE_DISABLE_DIRECT_HTTP1").as_deref() != Some(std::ffi::OsStr::new("1"))
    })
}

const BUFFER_CAPACITY: usize = 2048;
const RETAINED_BUFFERS: usize = 16;
static DIRECT_BUFFERS: std::sync::Mutex<Vec<BytesMut>> = std::sync::Mutex::new(Vec::new());

#[derive(Default)]
struct DirectBuffer(BytesMut);

impl DirectBuffer {
    fn checkout() -> Self {
        let cached = DIRECT_BUFFERS.lock().unwrap().pop();
        Self(cached.unwrap_or_else(|| BytesMut::with_capacity(BUFFER_CAPACITY)))
    }

    fn into_prefix(mut self) -> BytesMut {
        std::mem::take(&mut self.0)
    }
}

impl Drop for DirectBuffer {
    fn drop(&mut self) {
        if self.0.capacity() != BUFFER_CAPACITY {
            return;
        }
        let mut cache = DIRECT_BUFFERS.lock().unwrap();
        if cache.len() < RETAINED_BUFFERS {
            self.0.clear();
            cache.push(std::mem::take(&mut self.0));
        }
    }
}

pub(crate) async fn serve_direct<T>(
    mut io: T,
    state: &crate::proxy::State,
    peer: crate::identity::Peer,
    limits: &crate::config::Limits,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<PrefixedIo<T>>
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    use std::{sync::atomic::Ordering, time::Duration};
    let mut prefix = DirectBuffer::default();
    let Some(ip) = peer.ip().map(|ip| ip.to_string()) else {
        return Some(PrefixedIo::new(io, prefix.into_prefix()));
    };
    loop {
        let read = read_into(
            &mut io,
            &mut prefix,
            limits.max_header_bytes,
            limits.max_headers,
        );
        let read = tokio::select! {
            _ = shutdown.changed() => return None,
            result = tokio::time::timeout(Duration::from_millis(limits.client_headers_ms), read) => result,
        };
        match read {
            Ok(Ok(true)) => {}
            _ => return None,
        }
        let Some((used, target, generation, endpoint)) =
            select_direct(&prefix.0, state, peer, limits, ip.len())
        else {
            break;
        };
        let Ok(_slot) = state.requests.try_acquire() else {
            break;
        };
        let mut policy = generation.upstream_defaults;
        policy.lab_fast = true;
        let exchange = async {
            let mut lease = state
                .pool
                .acquire_direct(generation, endpoint, &policy)
                .await?;
            if !lease.has_fast_socket() {
                lease.complete(true);
                return Ok::<_, anyhow::Error>(None);
            }
            let mut id = uuid::Uuid::encode_buffer();
            let id = uuid::Uuid::new_v4().hyphenated().encode_lower(&mut id);
            state
                .logger
                .metrics
                .requests
                .fetch_add(1, Ordering::Relaxed);
            let mut response = DirectBuffer::checkout();
            let bytes = lease
                .direct_http1(target, &ip, id, &mut response.0, &mut io)
                .await?;
            lease.complete(true);
            Ok(Some(bytes))
        };
        let deadline = Duration::from_millis(limits.request_ms.min(limits.stream_idle_ms));
        match tokio::time::timeout(deadline, exchange).await {
            Ok(Ok(Some((keep_client, bytes)))) => {
                state
                    .logger
                    .metrics
                    .responses
                    .fetch_add(1, Ordering::Relaxed);
                state
                    .logger
                    .metrics
                    .response_bytes
                    .fetch_add(bytes as u64, Ordering::Relaxed);
                state
                    .logger
                    .metrics
                    .direct_http1_responses
                    .fetch_add(1, Ordering::Relaxed);
                if !keep_client {
                    return None;
                }
                if used == prefix.0.len() {
                    prefix = DirectBuffer::default();
                } else {
                    prefix.0.copy_within(used.., 0);
                    prefix.0.truncate(prefix.0.len() - used);
                }
            }
            Ok(Ok(None)) => break,
            _ => return None,
        }
    }
    Some(PrefixedIo::new(io, prefix.into_prefix()))
}

fn select_direct<'a>(
    prefix: &'a [u8],
    state: &crate::proxy::State,
    peer: crate::identity::Peer,
    limits: &crate::config::Limits,
    ip_len: usize,
) -> Option<(
    usize,
    &'a str,
    std::sync::Arc<crate::pool::Generation>,
    std::sync::Arc<crate::pool::Endpoint>,
)> {
    use std::sync::atomic::Ordering;
    let mut fields = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut fields[..limits.max_headers.min(128)]);
    let httparse::Status::Complete(used) = req.parse(prefix).ok()? else {
        return None;
    };
    let (host, target) = eligible_head(&req)?;
    let generation = state.generation.read().unwrap().clone();
    let conf = &generation.config;
    if state.logger.enabled()
        || crate::diagnostics::enabled()
        || conf.real_ip.is_some()
        || !conf.server_rewrites.is_empty()
        || !conf.server_policies.is_empty()
        || !conf.regex_server_names.is_empty()
        || conf.http_policy != Default::default()
    {
        return None;
    }
    let path = target.split('?').next().unwrap_or(target);
    let selection = generation
        .route(host, path, &mut Default::default())
        .ok()??;
    let route = selection.route;
    if !route.direct_http1
        || route.host != host
        || route.internal == Some(true)
        || route.parent.is_some()
        || route.http_policy != Default::default()
        || route.upstream_policy.is_some()
        || route.headers.is_some()
        || route.action.is_some()
        || route.allow_clients.is_some()
        || route.rate_zone.is_some()
        || route.content.is_some()
        || route.compression.is_some()
        || route.cache.is_some()
        || route.application.is_some()
        || route.memcached.is_some()
        || route.connect_retry.is_some()
        || route.upstreams.len() != 1
    {
        return None;
    }
    let endpoint = generation.select(route, peer)?;
    if endpoint.config.protocol != crate::config::UpstreamProtocol::Http1
        || endpoint.config.address.starts_with("unix:")
        || endpoint.config.resilience.is_some()
        || target.len() + endpoint.host.as_bytes().len() + ip_len + 160 > limits.max_header_bytes
    {
        return None;
    }
    if !state.ready.load(Ordering::Acquire) || generation.draining.load(Ordering::Acquire) {
        return None;
    }
    Some((used, target, generation, endpoint))
}

fn head_pending(prefix: &[u8], fields: usize) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut request = httparse::Request::new(&mut headers[..fields.min(128)]);
    matches!(request.parse(prefix), Ok(httparse::Status::Partial))
}

fn eligible_head<'a>(request: &httparse::Request<'_, 'a>) -> Option<(&'a str, &'a str)> {
    let target = request.path?;
    if request.method != Some("GET")
        || request.version != Some(1)
        || !target.starts_with('/')
        || !target.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || target.contains(['%', '#', '\\'])
        || !crate::proxy::normal_path(target.split('?').next()?)
    {
        return None;
    }
    let mut host = None;
    let mut explicit_length = false;
    for field in request.headers.iter() {
        if field.name.eq_ignore_ascii_case("host") && host.is_none() {
            host = std::str::from_utf8(field.value).ok();
        } else if field.name.eq_ignore_ascii_case("content-length")
            && field.value == b"0"
            && !explicit_length
        {
            explicit_length = true;
        } else if !(field.name.eq_ignore_ascii_case("connection")
            && field.value.eq_ignore_ascii_case(b"keep-alive"))
        {
            return None;
        }
    }
    let host = host?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return None;
    }
    Some((host, target))
}

async fn read_into<T: AsyncRead + Unpin>(
    io: &mut T,
    buffer: &mut DirectBuffer,
    cap: usize,
    fields: usize,
) -> io::Result<bool> {
    if buffer.0.is_empty() {
        let mut first = [0; 1];
        if io.read(&mut first).await? == 0 {
            return Ok(false);
        }
        *buffer = DirectBuffer::checkout();
        buffer.0.extend_from_slice(&first);
    }
    let prefix = &mut buffer.0;
    loop {
        if !head_pending(prefix, fields) || prefix.len() >= cap {
            return Ok(true);
        }
        let remaining = (cap - prefix.len()).min(4096);
        if io.take(remaining as u64).read_buf(prefix).await? == 0 {
            return Ok(!prefix.is_empty());
        }
    }
}
