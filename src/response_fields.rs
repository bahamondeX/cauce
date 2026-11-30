//! Compiled expiration and trailer fields for ordinary HTTP responses.
use crate::{body::ProxyBody, headers::response_add_status};
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    body::Frame,
    header::{CACHE_CONTROL, CONTENT_LENGTH, EXPIRES, LAST_MODIFIED, TRAILER},
    HeaderMap, Response, StatusCode, Version,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct Expiry {
    source: String,
    mode: ExpiryMode,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ExpiryMode {
    Off,
    Epoch,
    Max,
    Offset { seconds: i64, modified: bool },
}

impl TryFrom<String> for Expiry {
    type Error = &'static str;

    fn try_from(source: String) -> Result<Self, Self::Error> {
        let mode = match source.as_str() {
            "off" => ExpiryMode::Off,
            "epoch" => ExpiryMode::Epoch,
            "max" => ExpiryMode::Max,
            value => {
                let modified = value.strip_prefix("modified ");
                let value = modified.unwrap_or(value);
                let (negative, value) = match value.as_bytes().first() {
                    Some(b'-') => (true, &value[1..]),
                    Some(b'+') => (false, &value[1..]),
                    _ => (false, value),
                };
                let seconds = duration(value).ok_or("invalid response expiration")?;
                ExpiryMode::Offset {
                    seconds: if negative { -seconds } else { seconds },
                    modified: modified.is_some(),
                }
            }
        };
        Ok(Self { source, mode })
    }
}

impl From<Expiry> for String {
    fn from(expiry: Expiry) -> Self {
        expiry.source
    }
}

fn duration(source: &str) -> Option<i64> {
    let factors = [
        (b'y', 31_536_000i64),
        (b'M', 2_592_000),
        (b'w', 604_800),
        (b'd', 86_400),
        (b'h', 3_600),
        (b'm', 60),
        (b's', 1),
    ];
    let mut prev = 0;
    let mut total = 0i64;
    let mut rest = source.trim();
    if rest.is_empty() || rest.len() > 128 {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let number: i64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let factor = if let Some(unit) = rest.as_bytes().first().filter(|unit| **unit != b' ') {
            let rank = factors.iter().position(|(symbol, _)| symbol == unit)?;
            if rank < prev {
                return None;
            }
            prev = rank + 1;
            rest = &rest[1..];
            factors[rank].1
        } else {
            if !rest.trim().is_empty() {
                return None;
            }
            1
        };
        total = total.checked_add(number.checked_mul(factor)?)?;
        rest = rest.trim_start_matches(' ');
    }
    (total <= i32::MAX.into()).then_some(total)
}

impl Expiry {
    pub(crate) fn apply<B>(&self, response: &mut Response<B>) {
        if self.mode == ExpiryMode::Off || !response_add_status(response.status()) {
            return;
        }
        let headers = response.headers_mut();
        // Keep origin and application privacy requirements authoritative.
        if headers.contains_key(hyper::header::SET_COOKIE)
            || headers.get_all(CACHE_CONTROL).iter().any(|value| {
                value.to_str().is_err()
                    || value.to_str().is_ok_and(|value| {
                        value
                            .split(',')
                            .map(|field| field.trim().split('=').next().unwrap_or(""))
                            .any(|name| {
                                ["private", "no-store", "no-cache"]
                                    .iter()
                                    .any(|item| name.eq_ignore_ascii_case(item))
                            })
                    })
            })
        {
            return;
        }
        let (expires, control) = match self.mode {
            ExpiryMode::Off => return,
            ExpiryMode::Epoch => ("Thu, 01 Jan 1970 00:00:01 GMT".into(), "no-cache".into()),
            ExpiryMode::Max => (
                "Thu, 31 Dec 2037 23:55:55 GMT".into(),
                "max-age=315360000".into(),
            ),
            ExpiryMode::Offset { seconds, modified } => {
                let now = UNIX_EPOCH
                    + Duration::from_secs(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                    );
                let base = if modified && seconds != 0 {
                    headers
                        .get(LAST_MODIFIED)
                        .and_then(|value| httpdate::parse_http_date(value.to_str().ok()?).ok())
                        .unwrap_or(now)
                } else {
                    now
                };
                let offset = Duration::from_secs(seconds.unsigned_abs());
                let at = if seconds < 0 {
                    base.checked_sub(offset)
                } else {
                    base.checked_add(offset)
                };
                let Some(at) = at.filter(|at| {
                    at.duration_since(UNIX_EPOCH)
                        .is_ok_and(|span| span.as_secs() < 253_402_300_800)
                }) else {
                    return;
                };
                let control = if seconds < 0 {
                    "no-cache".into()
                } else {
                    at.duration_since(now).map_or_else(
                        |_| "no-cache".into(),
                        |remaining| format!("max-age={}", remaining.as_secs()),
                    )
                };
                (httpdate::fmt_http_date(at), control)
            }
        };
        headers.insert(EXPIRES, expires.parse().expect("HTTP date"));
        headers.insert(CACHE_CONTROL, control.parse().expect("cache control"));
    }
}

pub(crate) fn accepts_trailers(status: StatusCode) -> bool {
    status.as_u16() >= 200 && !matches!(status.as_u16(), 204 | 205 | 304)
}

pub(crate) fn append_trailers(
    mut response: Response<ProxyBody>,
    fields: HeaderMap,
    max_fields: usize,
    max_bytes: usize,
) -> Response<ProxyBody> {
    if fields.is_empty() {
        return response;
    }
    // A length-complete downstream body must remain live for the trailer frame.
    response.headers_mut().remove(CONTENT_LENGTH);
    if response.version() == Version::HTTP_11 {
        let mut advertised: Vec<_> = response
            .headers()
            .get_all(TRAILER)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .map(|name| name.trim().to_owned())
            .collect();
        for name in fields.keys() {
            if !advertised
                .iter()
                .any(|item| item.eq_ignore_ascii_case(name.as_str()))
            {
                advertised.push(name.to_string());
            }
        }
        response.headers_mut().insert(
            TRAILER,
            advertised
                .join(", ")
                .parse()
                .expect("validated trailer names"),
        );
    }
    response.map(|body| {
        StreamBody::new(futures_util::stream::unfold(
            (body, Some(fields)),
            move |(mut body, fields)| async move {
                let mut fields = fields?;
                match body.frame().await {
                    Some(Ok(frame)) => match frame.into_trailers() {
                        Ok(mut origin) => {
                            for (name, value) in &fields {
                                origin.append(name.clone(), value.clone());
                            }
                            let frame = if origin.len() <= max_fields
                                && origin
                                    .iter()
                                    .map(|(name, value)| name.as_str().len() + value.len() + 32)
                                    .sum::<usize>()
                                    <= max_bytes
                            {
                                Ok(Frame::trailers(origin))
                            } else {
                                Err("combined trailer limit".into())
                            };
                            Some((frame, (body, None)))
                        }
                        Err(data) => Some((Ok(data), (body, Some(fields)))),
                    },
                    Some(Err(error)) => Some((Err(error), (body, None))),
                    None => Some((
                        Ok(Frame::trailers(std::mem::take(&mut fields))),
                        (body, None),
                    )),
                }
            },
        ))
        .boxed_unsync()
    })
}
