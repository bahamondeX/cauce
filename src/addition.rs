//! Optional streaming before/after response inclusions on the parent exchange.
use crate::{
    body::{BoxError, ProxyBody},
    execution::Destination,
    subrequest::{Capture, Job},
};
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    body::{Body, Frame},
    header::*,
    Response, StatusCode,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Semaphore;

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "Spec", into = "Spec")]
pub(crate) struct Policy {
    spec: Spec,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before: Option<Target>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after: Option<Target>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    inherit: bool,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
enum Target {
    Uri(Destination),
    Flag(bool),
}

impl Target {
    fn path(&self) -> Option<&hyper::http::uri::PathAndQuery> {
        match self {
            Self::Uri(Destination::Path(path)) => Some(path),
            _ => None,
        }
    }
}

impl TryFrom<Spec> for Policy {
    type Error = anyhow::Error;

    fn try_from(spec: Spec) -> anyhow::Result<Self> {
        anyhow::ensure!(
            (spec.before.is_some()
                || spec.after.is_some()
                || (spec.inherit && spec.types.is_some()))
                && spec
                    .before
                    .iter()
                    .chain(spec.after.iter())
                    .all(|target| target.path().is_some() || matches!(target, Target::Flag(false))),
            "addition requires a local URI or false for each declared target"
        );
        anyhow::ensure!(
            spec.types
                .as_ref()
                .is_none_or(|types| (1..=16).contains(&types.len())
                    && types.iter().all(|mime| {
                        mime == "*"
                            || (mime.len() <= 64
                                && mime.split_once('/').is_some_and(|(kind, subtype)| {
                                    [kind, subtype].into_iter().all(|value| {
                                        !value.is_empty()
                                            && value.bytes().all(|byte| {
                                                byte.is_ascii_alphanumeric()
                                                    || b".+-_".contains(&byte)
                                            })
                                    })
                                }))
                    })),
            "invalid addition media type"
        );
        Ok(Self { spec })
    }
}

impl From<Policy> for Spec {
    fn from(policy: Policy) -> Self {
        policy.spec
    }
}

impl Policy {
    pub(crate) fn inherit(&self, parent: &Self) -> Self {
        if !self.spec.inherit {
            return self.clone();
        }
        let mut spec = self.spec.clone();
        spec.before = spec.before.or_else(|| parent.spec.before.clone());
        spec.after = spec.after.or_else(|| parent.spec.after.clone());
        spec.types = spec.types.or_else(|| parent.spec.types.clone());
        Self { spec }
    }

    pub(crate) fn targets(&self) -> [Option<&hyper::http::uri::PathAndQuery>; 2] {
        [&self.spec.before, &self.spec.after].map(|target| target.as_ref().and_then(Target::path))
    }

    pub(crate) fn active(&self) -> bool {
        self.targets().into_iter().any(|target| target.is_some())
    }

    pub(crate) fn applies(&self, response: &Response<ProxyBody>) -> bool {
        response.status() == StatusCode::OK
            && !response.headers().contains_key(CONTENT_ENCODING)
            && response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                .is_some_and(|mime| {
                    let mime = mime.trim();
                    !mime.eq_ignore_ascii_case("text/event-stream")
                        && !mime
                            .split(['+', '-'])
                            .next()
                            .unwrap_or_default()
                            .eq_ignore_ascii_case("application/grpc")
                        && self.spec.types.as_ref().map_or(
                            mime.eq_ignore_ascii_case("text/html"),
                            |types| {
                                types.iter().any(|selected| {
                                    selected == "*" || selected.eq_ignore_ascii_case(mime)
                                })
                            },
                        )
                })
    }
}

pub(crate) fn apply(
    mut response: Response<ProxyBody>,
    [before, after]: [Option<Job>; 2],
    head: bool,
    captures: &Arc<Semaphore>,
) -> Response<ProxyBody> {
    let headers = response.headers_mut();
    let length = headers
        .remove(CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.parse::<usize>().ok())
        .filter(|length| (1..=64 * 1024).contains(length));
    headers.remove(ACCEPT_RANGES);
    if let Some(etag) = headers.get(ETAG) {
        if etag.as_bytes().starts_with(b"\"") {
            let mut weak = b"W/".to_vec();
            weak.extend_from_slice(etag.as_bytes());
            if let Ok(value) = HeaderValue::from_bytes(&weak) {
                headers.insert(ETAG, value);
            }
        }
    }
    if head {
        return response;
    }
    // A bounded parent can release its upstream while the before child is
    // queued for that same pool. Unknown and large responses stay streaming.
    let capture = before
        .as_ref()
        .and(length)
        .and_then(|length| Capture::reserve(captures, length).ok());
    #[derive(Default)]
    struct Parts {
        before: Option<Job>,
        after: Option<Job>,
        main: Option<ProxyBody>,
        trailers: Option<HeaderMap>,
        capture: Option<Capture>,
        buffered: Option<bytes::Bytes>,
    }
    response.map(|body| {
        let frames = futures_util::stream::unfold(
            Parts {
                before,
                after,
                main: Some(body),
                trailers: None,
                capture,
                buffered: None,
            },
            |mut parts| async move {
                if let Some(job) = parts.before.take() {
                    let before = include(job);
                    tokio::pin!(before);
                    let included = loop {
                        if let (Some(main), Some(capture)) = (parts.main.as_mut(), parts.capture.as_mut()) {
                            if main.is_end_stream() {
                                parts.main = None;
                                continue;
                            }
                            tokio::select! {
                                biased;
                                result = &mut before => break result,
                                frame = main.frame() => match frame {
                                    Some(Ok(frame)) => match frame.into_data() {
                                        Ok(data) => {
                                            if capture.append(&data).is_err() {
                                                return Some((Err("addition parent exceeded its declared length".into()), Parts::default()));
                                            }
                                        }
                                        Err(frame) => {
                                            parts.trailers = frame.into_trailers().ok();
                                        }
                                    },
                                    Some(Err(error)) => return Some((Err(error), Parts::default())),
                                    None => parts.main = None,
                                },
                            }
                        } else {
                            break before.await;
                        }
                    };
                    parts.buffered = parts.capture.take().map(Capture::finish).filter(|bytes| !bytes.is_empty());
                    match included {
                        Ok(bytes) if !bytes.is_empty() => return Some((Ok(Frame::data(bytes)), parts)),
                        Ok(_) => (),
                        Err(error) => return Some((Err(error), Parts::default())),
                    }
                }
                if let Some(bytes) = parts.buffered.take() {
                    return Some((Ok(Frame::data(bytes)), parts));
                }
                if let Some(main) = &mut parts.main {
                    while let Some(frame) = main.frame().await {
                        match frame {
                            Ok(frame) => match frame.into_trailers() {
                                Ok(trailers) => parts.trailers = Some(trailers),
                                Err(data) => return Some((Ok(data), parts)),
                            },
                            Err(error) => return Some((Err(error), Parts::default())),
                        }
                    }
                    parts.main = None;
                }
                if let Some(job) = parts.after.take() {
                    match include(job).await {
                        Ok(bytes) if !bytes.is_empty() => {
                            return Some((Ok(Frame::data(bytes)), parts))
                        }
                        Ok(_) => (),
                        Err(error) => return Some((Err(error), Parts::default())),
                    }
                }
                parts
                    .trailers
                    .take()
                    .map(|trailers| (Ok(Frame::trailers(trailers)), parts))
            },
        );
        StreamBody::new(frames).boxed_unsync()
    })
}

async fn include(job: Job) -> Result<bytes::Bytes, BoxError> {
    let included = job.await.map_err(|_| "addition child failed")?;
    if !included.status.is_success() {
        return Err("addition child returned an unsuccessful status".into());
    }
    Ok(included.body)
}
