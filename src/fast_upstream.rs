//! Evaluation-only HTTP/1.1 transport. Hyper remains the default.
//! The accepted response is a 200 with one explicit Content-Length. httparse
//! parses the head; Tokio's length-limited reader bounds the body. An error
//! after writing consumes the socket. There is no retry path here.
mod continuity;

use crate::{application, config::Limits, proxy};
use anyhow::{ensure, Context, Result};
use bytes::{Bytes, BytesMut};
use futures_util::FutureExt;
use hyper::{
    body::{Body, Frame, SizeHint},
    header, HeaderMap, Method, Request, Response, Version,
};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context as TaskContext, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, Take};

pub(crate) trait Socket: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Socket for T {}
pub(crate) type Io = Box<dyn Socket>;
pub(crate) type Returned = Arc<Mutex<Option<FastUpstreamConn>>>;
const HEAD_CAP: usize = 8192;
const FIELD_CAP: usize = 64;

pub(crate) fn enabled(route: &str) -> bool {
    static ROUTE: OnceLock<Option<String>> = OnceLock::new();
    ROUTE
        .get_or_init(|| std::env::var("CAUCE_LAB_FAST_UPSTREAM_ROUTE").ok())
        .as_deref()
        == Some(route)
}

pub(crate) fn accepts<B>(request: &Request<B>) -> bool {
    let h = request.headers();
    request.method() == Method::GET
        && request.version() == Version::HTTP_11
        && ![
            header::UPGRADE,
            header::TRANSFER_ENCODING,
            header::TRAILER,
            header::EXPECT,
            header::CONNECTION,
            header::TE,
        ]
        .iter()
        .any(|k| h.contains_key(k))
        && h.get_all(header::CONTENT_LENGTH).iter().all(|v| v == "0")
}

pub(crate) fn head_fits<B>(request: &Request<B>, limits: &Limits) -> bool {
    request.uri().path_and_query().is_some_and(|path| {
        path.as_str().starts_with('/')
            && request.uri().authority().is_none()
            && path.as_str().len()
                + 17
                + request
                    .headers()
                    .iter()
                    .map(|(k, v)| k.as_str().len() + v.len() + 4)
                    .sum::<usize>()
                <= limits.max_header_bytes.min(HEAD_CAP)
    })
}

pub(crate) struct FastUpstreamConn {
    pub(crate) io: Io,
    write_buf: BytesMut,
    read_buf: BytesMut,
    capacity: Arc<crate::pool::DriverCapacity>,
}
impl FastUpstreamConn {
    pub(crate) fn new(io: Io, capacity: Arc<crate::pool::DriverCapacity>) -> Self {
        Self {
            io,
            write_buf: BytesMut::with_capacity(1024),
            read_buf: BytesMut::with_capacity(2048),
            capacity,
        }
    }
    // Only called with an exclusively owned, idle stream, between transactions.
    pub(crate) fn idle(&mut self) -> bool {
        self.io.read(&mut [0u8; 1]).now_or_never().is_none()
    }

    pub(crate) async fn exchange<B>(
        mut self,
        request: Request<B>,
        limits: &Limits,
        returned: Returned,
    ) -> Result<Response<FastBody>> {
        let path = request
            .uri()
            .path_and_query()
            .context("missing origin form")?
            .as_str();
        let cap = limits.max_header_bytes.min(HEAD_CAP);
        self.write_buf.clear();
        let len = path.len()
            + 17
            + request
                .headers()
                .iter()
                .map(|(k, v)| k.as_str().len() + v.len() + 4)
                .sum::<usize>();
        ensure!(len <= limits.max_header_bytes, "request head budget");
        self.write_buf.extend_from_slice(b"GET ");
        self.write_buf.extend_from_slice(path.as_bytes());
        self.write_buf.extend_from_slice(b" HTTP/1.1\r\n");
        for (name, value) in request.headers() {
            self.write_buf.extend_from_slice(name.as_str().as_bytes());
            self.write_buf.extend_from_slice(b": ");
            self.write_buf.extend_from_slice(value.as_bytes());
            self.write_buf.extend_from_slice(b"\r\n");
        }
        self.write_buf.extend_from_slice(b"\r\n");
        self.io.write_all(&self.write_buf).await?;
        self.io.flush().await?;
        self.read_buf.clear();
        let (headers, used, length, keep) = loop {
            let available = cap - self.read_buf.len();
            ensure!(available > 0, "upstream head budget");
            let n = (&mut self.io)
                .take(available as u64)
                .read_buf(&mut self.read_buf)
                .await?;
            ensure!(n > 0, "upstream closed in response head");
            let mut fields = [httparse::EMPTY_HEADER; FIELD_CAP];
            let mut head =
                httparse::Response::new(&mut fields[..limits.max_headers.min(FIELD_CAP)]);
            let httparse::Status::Complete(used) = head.parse(&self.read_buf)? else {
                continue;
            };
            ensure!(
                head.version == Some(1) && head.code == Some(200),
                "unsupported upstream response"
            );
            let mut map = HeaderMap::with_capacity(head.headers.len());
            for field in head.headers.iter() {
                map.append(
                    header::HeaderName::from_bytes(field.name.as_bytes())?,
                    header::HeaderValue::from_bytes(field.value)?,
                );
            }
            ensure!(
                !proxy::invalid_framing(&map) && !proxy::headers_exceed_limits(&map, limits),
                "upstream header policy"
            );
            ensure!(
                ![header::TRANSFER_ENCODING, header::TRAILER, header::UPGRADE]
                    .iter()
                    .any(|k| map.contains_key(k)),
                "unsupported upstream framing"
            );
            let len =
                application::response::content_length(&map)?.context("upstream length required")?;
            // Connection options other than ordinary keep-alive retire the socket.
            let keep = map
                .get_all(header::CONNECTION)
                .iter()
                .all(|v| v.as_bytes().eq_ignore_ascii_case(b"keep-alive"));
            break (map, used, len, keep);
        };
        let prefix = &self.read_buf[used..];
        ensure!(
            prefix.len() as u64 <= length,
            "surplus bytes after fixed body"
        );
        let prefix = Bytes::copy_from_slice(prefix);
        self.read_buf.clear();
        let rest = length - prefix.len() as u64;
        let mut body = FastBody {
            reader: Some(self.io.take(rest)),
            buffers: Some((self.write_buf, self.read_buf)),
            capacity: Some(self.capacity),
            prefix,
            returned,
            keep,
        };
        if length == 0 {
            body.finish();
        }
        let mut response = Response::new(body);
        *response.headers_mut() = headers;
        *response.version_mut() = Version::HTTP_11;
        Ok(response)
    }
}

pub(crate) struct FastBody {
    reader: Option<Take<Io>>,
    buffers: Option<(BytesMut, BytesMut)>,
    // A cancelled downstream can drop its lease while this reader still owns the socket.
    capacity: Option<Arc<crate::pool::DriverCapacity>>,
    prefix: Bytes,
    returned: Returned,
    keep: bool,
}
impl FastBody {
    fn finish(&mut self) {
        if let Some(reader) = self.reader.take() {
            if self.keep && reader.limit() == 0 {
                let (write_buf, read_buf) = self.buffers.take().expect("active upstream buffers");
                *self.returned.lock().unwrap() = Some(FastUpstreamConn {
                    io: reader.into_inner(),
                    write_buf,
                    read_buf,
                    capacity: self.capacity.take().unwrap(),
                });
            }
        }
    }
}
impl Body for FastBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let data = if !self.prefix.is_empty() {
            std::mem::take(&mut self.prefix)
        } else {
            let Some(reader) = self.reader.as_mut() else {
                return Poll::Ready(None);
            };
            let mut buf = [0u8; HEAD_CAP];
            let mut output = ReadBuf::new(&mut buf);
            match Pin::new(reader).poll_read(cx, &mut output) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    self.reader.take();
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(Ok(())) if output.filled().is_empty() => {
                    self.reader.take();
                    return Poll::Ready(Some(Err(io::Error::from(io::ErrorKind::UnexpectedEof))));
                }
                Poll::Ready(Ok(())) => Bytes::copy_from_slice(output.filled()),
            }
        };
        if self.reader.as_ref().is_some_and(|r| r.limit() == 0) {
            self.finish();
        }
        Poll::Ready(Some(Ok(Frame::data(data))))
    }
    fn is_end_stream(&self) -> bool {
        self.reader.is_none()
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(
            self.prefix.len() as u64 + self.reader.as_ref().map_or(0, |r| r.limit()),
        )
    }
}

impl FastUpstreamConn {
    /// A bounded HTTP/1.1 exchange. The caller owns the socket until TLS flush.
    pub(crate) async fn direct(
        &mut self,
        path: &str,
        host: &[u8],
        ip: &str,
        id: &str,
        head: &mut BytesMut,
        limits: &Limits,
        client: &mut (impl AsyncWrite + Unpin + Send),
    ) -> Result<(bool, bool, usize)> {
        self.write_buf.clear();
        for part in [
            &b"GET "[..],
            path.as_bytes(),
            b" HTTP/1.1\r\nHost: ",
            host,
            b"\r\nX-Forwarded-For: ",
            ip.as_bytes(),
            b"\r\nX-Forwarded-Proto: https\r\nX-Request-Id: ",
            id.as_bytes(),
            b"\r\n\r\n",
        ] {
            self.write_buf.extend_from_slice(part);
        }
        ensure!(
            self.write_buf.len() <= limits.max_header_bytes,
            "upstream request head budget"
        );
        self.io.write_all(&self.write_buf).await?;
        self.io.flush().await?;
        self.read_buf.clear();
        let (used, length, reusable) = loop {
            let remaining = limits
                .max_header_bytes
                .min(HEAD_CAP)
                .saturating_sub(self.read_buf.len());
            ensure!(remaining > 0, "upstream response head budget");
            let n = (&mut self.io)
                .take(remaining as u64)
                .read_buf(&mut self.read_buf)
                .await?;
            ensure!(n != 0, "upstream closed in response head");
            match direct_response_head(&self.read_buf, id, head, limits.max_headers) {
                Head::Pending if self.read_buf.len() < limits.max_header_bytes.min(HEAD_CAP) => {}
                Head::Fixed(used, length, reusable)
                    if length <= HEAD_CAP && length as u64 <= limits.max_body_bytes =>
                {
                    break (used, length, reusable);
                }
                _ => return continuity::handoff(self, id, head, limits, client).await,
            }
        };
        let expected = used + length;
        ensure!(self.read_buf.len() <= expected, "surplus upstream bytes");
        while self.read_buf.len() < expected {
            let remaining = (expected - self.read_buf.len()) as u64;
            let n = (&mut self.io)
                .take(remaining)
                .read_buf(&mut self.read_buf)
                .await?;
            ensure!(n != 0, "truncated upstream body");
        }
        head.extend_from_slice(&self.read_buf[used..]);
        client.write_all(head).await?;
        client.flush().await?;
        Ok((reusable, true, length))
    }
}

enum Head {
    Pending,
    Fixed(usize, usize, bool),
    Other,
}

fn direct_response_head(buffer: &[u8], id: &str, head: &mut BytesMut, max_headers: usize) -> Head {
    let mut fields = [httparse::EMPTY_HEADER; FIELD_CAP];
    let mut response = httparse::Response::new(&mut fields[..FIELD_CAP.min(max_headers)]);
    let used = match response.parse(buffer) {
        Ok(httparse::Status::Partial) => return Head::Pending,
        Ok(httparse::Status::Complete(used))
            if response.version == Some(1) && response.code == Some(200) =>
        {
            used
        }
        _ => return Head::Other,
    };
    let mut length = None;
    let mut reusable = true;
    head.clear();
    head.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    for field in response.headers.iter() {
        let name = field.name;
        let value = field.value;
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return Head::Other;
            }
            length = std::str::from_utf8(value)
                .ok()
                .and_then(|v| v.parse::<usize>().ok());
            if length.is_none() {
                return Head::Other;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if !value.eq_ignore_ascii_case(b"keep-alive") && !value.eq_ignore_ascii_case(b"close") {
                return Head::Other;
            }
            reusable &= !value.eq_ignore_ascii_case(b"close");
            continue;
        } else if name.eq_ignore_ascii_case("x-request-id")
            || name.eq_ignore_ascii_case("keep-alive")
        {
            continue;
        } else {
            if ![
                "content-type",
                "cache-control",
                "date",
                "server",
                "etag",
                "last-modified",
            ]
            .iter()
            .any(|allowed| name.eq_ignore_ascii_case(allowed))
            {
                return Head::Other;
            }
        }
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value);
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"X-Request-Id: ");
    head.extend_from_slice(id.as_bytes());
    head.extend_from_slice(b"\r\n\r\n");
    length.map_or(Head::Other, |length| Head::Fixed(used, length, reusable))
}
