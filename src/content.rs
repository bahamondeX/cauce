//! Compiled local content handlers and response lifetime accounting.
use crate::{
    admission::RequestSlot,
    body::{self, BoxError, ProxyBody},
    config::{Limits, Route},
    expression::{Evaluation, Expression, Phase, Program},
    pool::ms,
    static_files,
    telemetry::{Event, Logger},
};
use anyhow::{ensure, Result};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{
    body::{Body, Frame, SizeHint},
    header::HeaderValue,
    Method, Request, Response, StatusCode,
};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::time::{Instant as TokioInstant, Sleep};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Handler {
    Static(static_files::Policy),
    Direct(Direct),
    EmptyGif {
        #[serde(default, skip_serializing_if = "ModifiedSince::is_exact")]
        if_modified_since: ModifiedSince,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ModifiedSince {
    #[default]
    Exact,
    Before,
    Off,
}

impl ModifiedSince {
    fn is_exact(&self) -> bool {
        *self == Self::Exact
    }
}

pub(crate) enum Outcome {
    Response(Response<ProxyBody>),
    Navigate(crate::execution::Transition, crate::execution::Destination),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "DirectSpec", into = "DirectSpec")]
pub(crate) struct Direct {
    spec: DirectSpec,
    text: Bytes,
    content_type: HeaderValue,
    expression: Option<Expression>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectSpec {
    status: u16,
    #[serde(default)]
    body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body_expression: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
}

impl TryFrom<DirectSpec> for Direct {
    type Error = anyhow::Error;
    fn try_from(spec: DirectSpec) -> Result<Self> {
        ensure!(
            (200..=599).contains(&spec.status)
                && spec.status != 304
                && (!matches!(spec.status, 204 | 205) || spec.body.is_empty())
                && spec.body.len() <= 16384,
            "invalid direct response status or body"
        );
        let text = Bytes::copy_from_slice(spec.body.as_bytes());
        ensure!(
            spec.body_expression.is_none()
                || (spec.body.is_empty() && !matches!(spec.status, 204 | 205)),
            "body expression requires a response body and cannot accompany literal content"
        );
        let content_type = HeaderValue::from_str(
            spec.content_type
                .as_deref()
                .unwrap_or("text/plain; charset=utf-8"),
        )?;
        Ok(Self {
            spec,
            text,
            content_type,
            expression: None,
        })
    }
}
impl From<Direct> for DirectSpec {
    fn from(direct: Direct) -> Self {
        direct.spec
    }
}

impl Handler {
    pub(crate) fn apply_default_type(&mut self, default: Option<&HeaderValue>) {
        if let (Self::Direct(direct), Some(default)) = (self, default) {
            if direct.spec.content_type.is_none() {
                direct.content_type = default.clone();
            }
        }
    }

    pub(crate) fn compile_expressions(
        &mut self,
        program: &Program,
        scope: &crate::config_compiler::HttpPolicy,
    ) -> Result<()> {
        if let Self::Static(policy) = self {
            return policy.compile_expressions(program, scope);
        }
        if let Self::Direct(direct) = self {
            direct.expression = direct
                .spec
                .body_expression
                .as_deref()
                .map(|source| program.compile(source, Phase::PostAccess))
                .transpose()?;
        }
        Ok(())
    }

    pub(crate) fn needs_evaluation(&self) -> bool {
        match self {
            Self::Static(policy) => policy.needs_evaluation(),
            Self::Direct(direct) => direct
                .expression
                .as_ref()
                .is_some_and(|value| value.literal().is_none()),
            Self::EmptyGif { .. } => false,
        }
    }

    pub(crate) fn named_terminal(&self) -> Option<&str> {
        match self {
            Self::Static(policy) => policy.named_terminal(),
            Self::Direct(_) | Self::EmptyGif { .. } => None,
        }
    }

    pub fn validate(&self, route: &Route) -> Result<()> {
        if let Self::Static(policy) = self {
            policy.validate(route)?;
        }
        Ok(())
    }
    pub async fn response<B>(
        &self,
        request: &Request<B>,
        route: &Route,
        compression: Option<(&crate::compression::Policy, crate::compression::Choice)>,
        evaluation: Option<&mut Evaluation<'_>>,
        main_request: bool,
    ) -> Outcome {
        match self {
            Self::Static(policy) => {
                policy
                    .response(request, route, compression, evaluation)
                    .await
            }
            Self::EmptyGif { if_modified_since } => {
                Outcome::Response(empty_gif(request, *if_modified_since, main_request))
            }
            Self::Direct(direct) => {
                let text = match &direct.expression {
                    None => direct.text.clone(),
                    Some(expression) => {
                        if let Some(literal) = expression.literal() {
                            literal.clone()
                        } else {
                            match expression
                                .evaluate(evaluation.expect("dynamic response evaluation"))
                            {
                                Ok(rendered) => rendered,
                                Err(()) => {
                                    return Outcome::Response(
                                        Response::builder()
                                            .status(500)
                                            .body(body::full(""))
                                            .unwrap(),
                                    )
                                }
                            }
                        }
                    }
                };
                let status =
                    StatusCode::from_u16(direct.spec.status).expect("validated direct status");
                let mut response = Response::builder().status(status);
                if !matches!(status.as_u16(), 204 | 205) {
                    response = response
                        .header("content-type", &direct.content_type)
                        .header("content-length", text.len());
                }
                Outcome::Response(
                    response
                        .body(body::full(if request.method() == Method::HEAD {
                            Bytes::new()
                        } else {
                            text
                        }))
                        .unwrap(),
                )
            }
        }
    }
}

fn empty_gif<B>(
    request: &Request<B>,
    modified_since: ModifiedSince,
    main_request: bool,
) -> Response<ProxyBody> {
    use hyper::header::{
        CONTENT_LENGTH, CONTENT_TYPE, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH,
        IF_UNMODIFIED_SINCE, LAST_MODIFIED,
    };
    // A single transparent pixel. The wire bytes and modification time are
    // part of the empty_gif compatibility contract.
    const GIF: &[u8; 43] =
        b"GIF89a\x01\0\x01\0\x80\x01\0\0\0\0\xff\xff\xff\x21\xf9\x04\x01\0\0\x01\0\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x4c\x01\0\x3b";
    const MODIFIED: &str = "Mon, 28 Sep 1970 06:00:00 GMT";

    let head = request.method() == Method::HEAD;
    let empty = |status| {
        Response::builder()
            .status(status)
            .body(body::full(""))
            .unwrap()
    };
    if request.method() != Method::GET && !head {
        return empty(StatusCode::METHOD_NOT_ALLOWED);
    }
    let actual = std::time::UNIX_EPOCH + Duration::from_secs(23_349_600);
    let headers = request.headers();
    let date = |value: &HeaderValue| httpdate::parse_http_date(value.to_str().ok()?).ok();
    if main_request {
        if headers
            .get(IF_UNMODIFIED_SINCE)
            .is_some_and(|value| date(value).is_none_or(|limit| actual > limit))
            || headers
                .get(IF_MATCH)
                .is_some_and(|value| value.as_bytes() != b"*")
        {
            return empty(StatusCode::PRECONDITION_FAILED);
        }
        let ims = headers.get(IF_MODIFIED_SINCE);
        let inm = headers.get(IF_NONE_MATCH);
        if (ims.is_some() || inm.is_some())
            && ims.is_none_or(|value| {
                date(value).is_some_and(|limit| match modified_since {
                    ModifiedSince::Off => false,
                    ModifiedSince::Exact => actual == limit,
                    ModifiedSince::Before => actual <= limit,
                })
            })
            && inm.is_none_or(|value| value.as_bytes() == b"*")
        {
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(LAST_MODIFIED, MODIFIED)
                .body(body::full(""))
                .unwrap();
        }
    }
    Response::builder()
        .header(CONTENT_TYPE, "image/gif")
        .header(CONTENT_LENGTH, GIF.len())
        .header(LAST_MODIFIED, MODIFIED)
        .body(body::full(if head {
            Bytes::new()
        } else {
            Bytes::from_static(GIF)
        }))
        .unwrap()
}

pub(crate) struct Completion {
    pub event: Option<Event>,
    pub logger: Logger,
    pub started: Instant,
    pub slot: RequestSlot,
}
impl Completion {
    pub fn wrap(
        mut self,
        response: Response<ProxyBody>,
        limits: &Limits,
        deadline: TokioInstant,
    ) -> Response<ProxyBody> {
        if let Some(event) = &mut self.event {
            event.status = response.status().as_u16();
        }
        if response.body().is_end_stream() {
            self.finish(0, "complete", Instant::now());
            return response;
        }
        let idle = Duration::from_millis(limits.stream_idle_ms);
        let expected = response
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok());
        response.map(|inner| {
            LocalBody {
                inner,
                completion: Some(self),
                idle,
                deadline,
                timer: Box::pin(tokio::time::sleep_until(
                    deadline.min(TokioInstant::now() + idle),
                )),
                headers_at: Instant::now(),
                bytes: 0,
                expected,
            }
            .boxed_unsync()
        })
    }
    fn finish(self, bytes: u64, outcome: &'static str, headers_at: Instant) {
        let Self {
            event,
            logger,
            started,
            slot,
        } = self;
        let metrics = &logger.metrics;
        metrics.response_bytes.fetch_add(bytes, Ordering::Relaxed);
        if outcome == "complete" {
            metrics.responses.fetch_add(1, Ordering::Relaxed);
        } else {
            metrics.body_errors.fetch_add(1, Ordering::Relaxed);
        }
        if outcome == "cancelled" {
            metrics.cancellations.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(mut event) = event {
            event.duration_ms = ms(started);
            event.transfer_ms = Some(ms(headers_at));
            event.response_bytes = bytes;
            event.outcome = outcome;
            if outcome != "complete" {
                event.error_direction = Some(if outcome == "cancelled" {
                    "downstream"
                } else {
                    "proxy"
                });
                event.error_category = Some("stream");
                event.error_phase = Some("transfer");
                event.reason = Some(outcome);
            }
            logger.emit(event);
        }
        drop(slot);
    }
}

struct LocalBody {
    inner: ProxyBody,
    completion: Option<Completion>,
    idle: Duration,
    deadline: TokioInstant,
    timer: Pin<Box<Sleep>>,
    headers_at: Instant,
    bytes: u64,
    expected: Option<u64>,
}
impl LocalBody {
    fn finish(&mut self, outcome: &'static str) {
        if let Some(state) = self.completion.take() {
            state.finish(self.bytes, outcome, self.headers_at);
        }
    }
}
impl Drop for LocalBody {
    fn drop(&mut self) {
        self.finish("cancelled");
    }
}
impl Body for LocalBody {
    type Data = Bytes;
    type Error = BoxError;
    fn is_end_stream(&self) -> bool {
        self.completion.is_none()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.completion.is_none() {
            return Poll::Ready(None);
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            self.finish("stream_timeout");
            return Poll::Ready(Some(Err("stream_timeout".into())));
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                self.bytes += frame.data_ref().map_or(0, |data| data.len() as u64);
                if self.inner.is_end_stream() || self.expected == Some(self.bytes) {
                    self.finish("complete");
                } else {
                    let until = self.deadline.min(TokioInstant::now() + self.idle);
                    self.timer.as_mut().reset(until);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                self.finish("body_error");
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                self.finish("complete");
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
