//! Incremental SSI comments with explicitly admitted virtual destinations.
use crate::{body::ProxyBody, execution::Destination, subrequest::Job};
use anyhow::{ensure, Result};
use bytes::{Buf, Bytes, BytesMut};
use http_body_util::{BodyExt, StreamBody};
use hyper::{body::Frame, header::*, http::uri::PathAndQuery, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

const START: &[u8] = b"<!--#";
const END: &[u8] = b"-->";
const WINDOW: usize = 4096;
const DEFAULT_ERROR: &[u8] = b"[an error occurred while processing the directive]";

pub(crate) type Includes = Box<dyn FnMut(&PathAndQuery) -> Option<Job> + Send>;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policy {
    pub(crate) enabled: Option<bool>,
    silent_errors: Option<bool>,
    last_modified: Option<bool>,
    value_length: Option<usize>,
    types: Option<Vec<String>>,
    virtual_includes: Option<Vec<String>>,
    #[serde(skip)]
    targets: Arc<[PathAndQuery]>,
}

impl Policy {
    pub(crate) fn inherit(&self, parent: &Self) -> Self {
        Self {
            enabled: self.enabled.or(parent.enabled),
            silent_errors: self.silent_errors.or(parent.silent_errors),
            last_modified: self.last_modified.or(parent.last_modified),
            value_length: self.value_length.or(parent.value_length),
            types: self.types.as_ref().or(parent.types.as_ref()).cloned(),
            virtual_includes: self
                .virtual_includes
                .as_ref()
                .or(parent.virtual_includes.as_ref())
                .cloned(),
            targets: Arc::default(),
        }
    }

    pub(crate) fn compile(&mut self) -> Result<()> {
        ensure!(
            self.value_length.is_none_or(|n| (1..=1024).contains(&n)),
            "invalid SSI value length"
        );
        if let Some(types) = &self.types {
            ensure!(
                (1..=16).contains(&types.len())
                    && types.iter().all(|mime| mime == "*"
                        || (mime.len() <= 80
                            && mime.split_once('/').is_some_and(|(kind, subtype)| !kind
                                .is_empty()
                                && !subtype.is_empty()
                                && mime
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"/.+-_".contains(&b))))),
                "invalid SSI media type"
            );
        }
        let targets = self.virtual_includes.as_deref().unwrap_or_default();
        ensure!(targets.len() <= 8, "too many SSI virtual destinations");
        self.targets = targets
            .iter()
            .map(|value| match Destination::path(value.as_bytes(), None) {
                Ok(Destination::Path(path)) => Ok(path),
                _ => Err(anyhow::anyhow!("invalid SSI virtual destination")),
            })
            .collect::<Result<Vec<_>>>()?
            .into();
        Ok(())
    }

    pub(crate) fn applies<B>(&self, response: &Response<B>) -> bool {
        let fields = response.headers();
        self.enabled == Some(true)
            && crate::response_fields::accepts_trailers(response.status())
            && response.status() != StatusCode::PARTIAL_CONTENT
            && !fields.contains_key(CONTENT_ENCODING)
            && !fields.contains_key(CONTENT_RANGE)
            && !crate::representation::no_transform(fields)
            && fields
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|mime| mime.split(';').next())
                .is_some_and(|mime| {
                    let mime = mime.trim();
                    !mime.eq_ignore_ascii_case("text/event-stream")
                        && !mime
                            .get(..16)
                            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("application/grpc"))
                        && (mime.eq_ignore_ascii_case("text/html")
                            || self.types.as_ref().is_some_and(|types| {
                                types
                                    .iter()
                                    .any(|value| value == "*" || value.eq_ignore_ascii_case(mime))
                            }))
                })
    }

    pub(crate) fn apply(
        &self,
        response: &mut Response<ProxyBody>,
        includes: Option<Includes>,
        head: bool,
        limit: u64,
    ) {
        let fields = response.headers_mut();
        for field in [CONTENT_LENGTH, ACCEPT_RANGES] {
            fields.remove(field);
        }
        if self.last_modified == Some(true) {
            crate::representation::weaken_etag(fields);
        } else {
            fields.remove(ETAG);
            fields.remove(LAST_MODIFIED);
        }
        if head {
            return;
        }
        let state = State {
            body: std::mem::replace(response.body_mut(), crate::body::full("")),
            includes: includes.expect("SSI body context"),
            targets: self.targets.clone(),
            vars: BTreeMap::new(),
            buffer: BytesMut::with_capacity(WINDOW),
            pending: Bytes::new(),
            footer: None,
            ended: false,
            discard: false,
            commands: 0,
            value_length: self.value_length.unwrap_or(255),
            silent: self.silent_errors.unwrap_or(false),
            produced: 0,
            limit,
        };
        *response.body_mut() = StreamBody::new(futures_util::stream::try_unfold(
            state,
            |mut state| async move { Ok(state.next().await?.map(|frame| (frame, state))) },
        ))
        .boxed_unsync();
    }
}

struct State {
    body: ProxyBody,
    includes: Includes,
    targets: Arc<[PathAndQuery]>,
    vars: BTreeMap<String, String>,
    buffer: BytesMut,
    pending: Bytes,
    footer: Option<Frame<Bytes>>,
    ended: bool,
    discard: bool,
    commands: usize,
    value_length: usize,
    silent: bool,
    produced: u64,
    limit: u64,
}

fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len())
        .position(|window| window == needle)
}

impl State {
    async fn next(&mut self) -> Result<Option<Frame<Bytes>>, crate::body::BoxError> {
        while !self.ended || !self.buffer.is_empty() {
            let needs_input = if self.discard {
                find(&self.buffer, END).is_none()
            } else {
                match find(&self.buffer, START) {
                    Some(0) => find(&self.buffer[START.len()..], END).is_none(),
                    Some(_) => false,
                    None => self.buffer.len() < START.len(),
                }
            };
            if self.pending.is_empty() && self.buffer.len() < WINDOW && !self.ended && needs_input {
                match self.body.frame().await.transpose()? {
                    Some(frame) => match frame.into_data() {
                        Ok(bytes) => self.pending = bytes,
                        Err(footer) => {
                            self.footer = Some(footer);
                            self.ended = true;
                        }
                    },
                    None => self.ended = true,
                }
            }
            let take = self.pending.len().min(WINDOW - self.buffer.len());
            self.buffer.extend_from_slice(&self.pending[..take]);
            self.pending.advance(take);
            if self.discard {
                if let Some(end) = find(&self.buffer, END) {
                    self.buffer.advance(end + END.len());
                    self.discard = false;
                } else if self.ended {
                    self.buffer.clear();
                } else {
                    self.buffer
                        .advance(self.buffer.len().saturating_sub(END.len() - 1));
                }
            } else if let Some(start) = find(&self.buffer, START) {
                if start > 0 {
                    let bytes = self.buffer.split_to(start).freeze();
                    return self.emit(bytes);
                }
                if let Some(end) = find(&self.buffer[START.len()..], END) {
                    let bytes = self.buffer.split_to(START.len() + end + END.len());
                    self.commands += 1;
                    let output = if self.commands > 64 {
                        return Err("SSI command budget".into());
                    } else {
                        self.command(&bytes[START.len()..START.len() + end])
                            .await
                            .unwrap_or_else(|| self.error())
                    };
                    if !output.is_empty() {
                        return self.emit(output);
                    }
                } else if self.buffer.len() == WINDOW || self.ended {
                    if self.ended {
                        self.buffer.clear();
                    } else {
                        self.buffer.advance(WINDOW - (END.len() - 1));
                        self.discard = true;
                    }
                    let error = self.error();
                    if !error.is_empty() {
                        return self.emit(error);
                    }
                }
            } else {
                let keep = if self.ended {
                    0
                } else {
                    (1..START.len())
                        .rev()
                        .find(|n| self.buffer.ends_with(&START[..*n]))
                        .unwrap_or(0)
                };
                let ready = self.buffer.len() - keep;
                if ready > 0 {
                    let bytes = self.buffer.split_to(ready).freeze();
                    return self.emit(bytes);
                }
            }
            tokio::task::consume_budget().await;
        }
        Ok(self.footer.take())
    }

    fn emit(&mut self, data: Bytes) -> Result<Option<Frame<Bytes>>, crate::body::BoxError> {
        self.produced += data.len() as u64;
        if self.produced > self.limit {
            return Err("SSI output budget".into());
        }
        Ok(Some(Frame::data(data)))
    }

    fn error(&self) -> Bytes {
        if self.silent {
            Bytes::new()
        } else {
            Bytes::from_static(DEFAULT_ERROR)
        }
    }

    async fn command(&mut self, source: &[u8]) -> Option<Bytes> {
        let source = std::str::from_utf8(source).ok()?.trim();
        let (command, tail) = source.split_once(char::is_whitespace)?;
        let mut args = arguments(tail, self.value_length)?;
        match command {
            "include" => {
                let path = args.remove("virtual")?;
                if !args.is_empty() {
                    return None;
                }
                let target = self.targets.iter().find(|target| target.as_str() == path)?;
                let found = (self.includes)(target)?.await.ok()?;
                found.status.is_success().then_some(found.body)
            }
            "set" => {
                let name = args.remove("var")?;
                let value = args.remove("value")?;
                if !args.is_empty()
                    || !valid_name(name)
                    || (self.vars.len() >= 16 && !self.vars.contains_key(name))
                {
                    return None;
                }
                self.vars.insert(name.to_owned(), value.to_owned());
                Some(Bytes::new())
            }
            "echo" => {
                let name = args.remove("var")?;
                let fallback = args.remove("default").unwrap_or("(none)");
                if !args.is_empty() || !valid_name(name) {
                    return None;
                }
                let value = self.vars.get(name).map(String::as_str).unwrap_or(fallback);
                let mut out = Vec::new();
                for byte in value.bytes() {
                    match byte {
                        b'&' => out.extend_from_slice(b"&amp;"),
                        b'<' => out.extend_from_slice(b"&lt;"),
                        b'>' => out.extend_from_slice(b"&gt;"),
                        b'"' => out.extend_from_slice(b"&quot;"),
                        byte => out.push(byte),
                    }
                }
                Some(out.into())
            }
            _ => None,
        }
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn arguments(mut tail: &str, value_length: usize) -> Option<BTreeMap<&str, &str>> {
    let mut args = BTreeMap::new();
    while !tail.trim().is_empty() {
        let (key, rest) = tail.trim_start().split_once('=')?;
        let key = key.trim_end();
        let rest = rest.trim_start();
        let quote = *rest.as_bytes().first()? as char;
        if !matches!(quote, '"' | '\'') || !valid_name(key) {
            return None;
        }
        let (value, suffix) = rest[1..].split_once(quote)?;
        if value.len() > value_length || args.len() >= 4 || args.insert(key, value).is_some() {
            return None;
        }
        if !suffix.is_empty() && !suffix.starts_with(char::is_whitespace) {
            return None;
        }
        tail = suffix;
    }
    Some(args)
}
