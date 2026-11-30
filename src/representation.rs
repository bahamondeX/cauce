//! Representation stages used by configured body filters.
use hyper::{header::*, HeaderMap, Method, Request};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Plan {
    // Cached representations are captured before filters. A composition
    // serves private transformed bytes independently of that cache entry.
    pub(crate) private_output: bool,
    pub(crate) whole_input: bool,
}

impl Plan {
    pub(crate) fn prepare<B>(self, request: &mut Request<B>) {
        if !self.whole_input || !matches!(request.method(), &Method::GET | &Method::HEAD) {
            return;
        }
        let headers = request.headers_mut();
        for name in [RANGE, IF_RANGE, IF_NONE_MATCH, IF_MODIFIED_SINCE] {
            headers.remove(name);
        }
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }

    pub(crate) fn protect_output(self, headers: &mut HeaderMap, addition: bool) {
        if !self.private_output {
            return;
        }
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
        headers.remove(EXPIRES);
        if addition {
            headers.remove(ETAG);
            headers.remove(LAST_MODIFIED);
        }
        for name in ["content-md5", "content-digest", "repr-digest", "digest"] {
            headers.remove(name);
        }
    }
}

pub(crate) fn weaken_etag(headers: &mut HeaderMap) {
    if let Some(etag) = headers
        .get(ETAG)
        .filter(|value| value.as_bytes().starts_with(b"\""))
    {
        let mut weak = b"W/".to_vec();
        weak.extend_from_slice(etag.as_bytes());
        if let Ok(value) = HeaderValue::from_bytes(&weak) {
            headers.insert(ETAG, value);
        }
    }
}

pub(crate) fn no_transform(headers: &HeaderMap) -> bool {
    headers.get_all(CACHE_CONTROL).iter().any(|entry| {
        entry.to_str().is_ok_and(|entry| {
            entry
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("no-transform"))
        })
    })
}
