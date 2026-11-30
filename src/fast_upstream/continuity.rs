use super::{FastUpstreamConn, Limits};
use anyhow::{ensure, Context, Result};
use bytes::{Buf, BytesMut};
use hyper::{header, HeaderMap, StatusCode};
use std::{future::Future, pin::Pin};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

const BLOCK: usize = 8192;

#[cold]
#[inline(never)]
pub(super) fn handoff<'a, W: AsyncWrite + Unpin + Send>(
    origin: &'a mut FastUpstreamConn,
    id: &'a str,
    head: &'a mut BytesMut,
    limits: &'a Limits,
    client: &'a mut W,
) -> Pin<Box<impl Future<Output = Result<(bool, bool, usize)>> + Send + 'a>> {
    Box::pin(relay(origin, id, head, limits, client))
}

enum Body {
    Fixed(u64),
    Chunked,
    UntilClose,
}

async fn relay(
    origin: &mut FastUpstreamConn,
    id: &str,
    head: &mut BytesMut,
    limits: &Limits,
    client: &mut (impl AsyncWrite + Unpin),
) -> Result<(bool, bool, usize)> {
    let (body, reusable) = loop {
        let (used, body, reusable, interim) = loop {
            if let Some(parsed) = response_head(origin, id, head, limits)? {
                break parsed;
            }
            fill(origin, limits.max_header_bytes).await?;
        };
        origin.read_buf.advance(used);
        if interim {
            client.write_all(head).await?;
            client.flush().await?;
        } else {
            break (body, reusable);
        }
    };
    if let Body::Fixed(length) = body {
        ensure!(
            length <= limits.max_body_bytes,
            "upstream response body limit"
        );
        ensure!(
            origin.read_buf.len() as u64 <= length,
            "surplus upstream bytes"
        );
    }
    let close = matches!(body, Body::UntilClose);
    client.write_all(head).await?;
    let bytes = match body {
        Body::Fixed(length) => copy_exact(origin, client, length).await?,
        Body::Chunked => chunks(origin, client, limits).await?,
        Body::UntilClose => {
            let mut bytes = 0u64;
            loop {
                let available = origin.read_buf.len() as u64;
                bytes = bytes
                    .checked_add(available)
                    .context("upstream body overflow")?;
                ensure!(
                    bytes <= limits.max_body_bytes,
                    "upstream response body limit"
                );
                client.write_all(&origin.read_buf).await?;
                origin.read_buf.clear();
                if (&mut origin.io)
                    .take(BLOCK as u64)
                    .read_buf(&mut origin.read_buf)
                    .await?
                    == 0
                {
                    break bytes;
                }
            }
        }
    };
    ensure!(origin.read_buf.is_empty(), "surplus upstream bytes");
    client.flush().await?;
    if close {
        client.shutdown().await?;
    }
    // Advancing the read buffer can leave a small tail of a larger allocation.
    if origin.read_buf.capacity() < 2048 || origin.read_buf.capacity() > BLOCK {
        origin.read_buf = BytesMut::with_capacity(2048);
    }
    Ok((reusable && !close, !close, usize::try_from(bytes)?))
}

fn response_head(
    origin: &FastUpstreamConn,
    id: &str,
    output: &mut BytesMut,
    limits: &Limits,
) -> Result<Option<(usize, Body, bool, bool)>> {
    let mut fields = vec![httparse::EMPTY_HEADER; limits.max_headers];
    let mut parsed = httparse::Response::new(&mut fields);
    let httparse::Status::Complete(used) = parsed.parse(&origin.read_buf)? else {
        return Ok(None);
    };
    ensure!(
        used <= limits.max_header_bytes,
        "upstream response head limit"
    );
    let status = StatusCode::from_u16(parsed.code.context("missing status")?)?;
    ensure!(
        status != StatusCode::SWITCHING_PROTOCOLS,
        "unexpected upstream upgrade"
    );
    let mut headers = HeaderMap::with_capacity(parsed.headers.len());
    for field in parsed.headers.iter() {
        headers.append(
            header::HeaderName::from_bytes(field.name.as_bytes())?,
            header::HeaderValue::from_bytes(field.value)?,
        );
    }
    if headers.get_all(header::TRANSFER_ENCODING).iter().count() == 1
        && headers[header::TRANSFER_ENCODING]
            .as_bytes()
            .eq_ignore_ascii_case(b"chunked")
    {
        headers.insert(
            header::TRANSFER_ENCODING,
            header::HeaderValue::from_static("chunked"),
        );
    }
    ensure!(
        !crate::proxy::invalid_framing(&headers),
        "invalid upstream framing"
    );
    let length = crate::application::response::content_length(&headers)?;
    let chunked = headers.contains_key(header::TRANSFER_ENCODING);
    let tokens = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim);
    let mut reusable = parsed.version == Some(1);
    let mut close = false;
    for token in tokens {
        reusable |= token.eq_ignore_ascii_case("keep-alive");
        close |= token.eq_ignore_ascii_case("close");
    }
    let interim = status.is_informational();
    let empty = interim || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED;
    ensure!(
        !chunked || !empty || status == StatusCode::NOT_MODIFIED,
        "transfer coding on a bodyless response"
    );
    let body = if empty {
        Body::Fixed(0)
    } else if chunked {
        Body::Chunked
    } else if let Some(length) = length {
        Body::Fixed(length)
    } else {
        Body::UntilClose
    };
    let trailers = headers.get(header::TRAILER).cloned();
    crate::proxy::strip_hop(&mut headers);
    headers.remove("x-request-id");
    headers.remove(header::TE);
    headers.remove(header::TRAILER);
    headers.remove(header::UPGRADE);
    if interim || status == StatusCode::NO_CONTENT {
        headers.remove(header::CONTENT_LENGTH);
    }
    output.clear();
    let line = format!(
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    );
    output.extend_from_slice(line.as_bytes());
    for (name, value) in &headers {
        if name.as_str().starts_with("x-accel-") {
            continue;
        }
        append_field(output, name.as_str().as_bytes(), value.as_bytes());
    }
    if chunked && !empty {
        output.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        if let Some(trailers) = trailers {
            append_field(output, b"Trailer", trailers.as_bytes());
        }
    } else if matches!(body, Body::UntilClose) {
        output.extend_from_slice(b"Connection: close\r\n");
    }
    if !interim {
        append_field(output, b"X-Request-Id", id.as_bytes());
    }
    output.extend_from_slice(b"\r\n");
    Ok(Some((used, body, reusable && !close, interim)))
}

fn append_field(out: &mut BytesMut, name: &[u8], value: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

async fn fill(origin: &mut FastUpstreamConn, cap: usize) -> Result<()> {
    let room = cap.saturating_sub(origin.read_buf.len()).min(BLOCK);
    ensure!(room > 0, "upstream framing section too large");
    let n = (&mut origin.io)
        .take(room as u64)
        .read_buf(&mut origin.read_buf)
        .await?;
    ensure!(n != 0, "truncated upstream response");
    Ok(())
}

async fn copy_exact(
    origin: &mut FastUpstreamConn,
    client: &mut (impl AsyncWrite + Unpin),
    size: u64,
) -> Result<u64> {
    let mut left = size;
    while left > 0 {
        if origin.read_buf.is_empty() {
            fill(origin, left.min(BLOCK as u64) as usize).await?;
        }
        let n = (origin.read_buf.len() as u64).min(left) as usize;
        client.write_all(&origin.read_buf[..n]).await?;
        origin.read_buf.advance(n);
        left -= n as u64;
    }
    Ok(size)
}

async fn chunks(
    origin: &mut FastUpstreamConn,
    client: &mut (impl AsyncWrite + Unpin),
    limits: &Limits,
) -> Result<u64> {
    let mut total = 0u64;
    loop {
        let (used, size) = loop {
            match httparse::parse_chunk_size(&origin.read_buf)
                .map_err(|_| anyhow::anyhow!("invalid upstream chunk size"))?
            {
                httparse::Status::Complete(parts) => break parts,
                httparse::Status::Partial => fill(origin, limits.max_header_bytes).await?,
            }
        };
        origin.read_buf.advance(used);
        if size == 0 {
            break;
        }
        total = total.checked_add(size).context("upstream body overflow")?;
        ensure!(
            total <= limits.max_body_bytes,
            "upstream response body limit"
        );
        client.write_all(format!("{size:x}\r\n").as_bytes()).await?;
        copy_exact(origin, client, size).await?;
        while origin.read_buf.len() < 2 {
            fill(origin, 2).await?;
        }
        ensure!(
            &origin.read_buf[..2] == b"\r\n",
            "invalid upstream chunk delimiter"
        );
        origin.read_buf.advance(2);
        client.write_all(b"\r\n").await?;
    }
    let mut trailers = BytesMut::new();
    let used = loop {
        let mut fields = vec![httparse::EMPTY_HEADER; limits.max_headers];
        match httparse::parse_headers(&origin.read_buf, &mut fields)? {
            httparse::Status::Partial => fill(origin, limits.max_header_bytes).await?,
            httparse::Status::Complete((used, parsed)) => {
                ensure!(used <= limits.max_header_bytes, "upstream trailer limit");
                for field in parsed {
                    let name = header::HeaderName::from_bytes(field.name.as_bytes())?;
                    let value = header::HeaderValue::from_bytes(field.value)?;
                    ensure!(
                        ![
                            "content-length",
                            "transfer-encoding",
                            "connection",
                            "trailer",
                            "host",
                            "upgrade",
                            "authorization",
                            "proxy-authorization",
                            "proxy-authenticate",
                            "te",
                            "keep-alive",
                            "proxy-connection"
                        ]
                        .contains(&name.as_str())
                            && !name.as_str().starts_with("x-accel-"),
                        "invalid upstream trailer field"
                    );
                    append_field(&mut trailers, name.as_str().as_bytes(), value.as_bytes());
                }
                break used;
            }
        }
    };
    origin.read_buf.advance(used);
    ensure!(origin.read_buf.is_empty(), "surplus upstream chunked bytes");
    client.write_all(b"0\r\n").await?;
    client.write_all(&trailers).await?;
    client.write_all(b"\r\n").await?;
    Ok(total)
}
