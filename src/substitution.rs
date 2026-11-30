//! Bounded streaming, ASCII-case-insensitive response substitution.
use crate::{
    body::ProxyBody,
    expression::{Evaluation, Expression, Phase, Program},
};
use anyhow::{ensure, Result};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, StreamBody};
use hyper::{body::Frame, header::*, Response, StatusCode};
use serde::{Deserialize, Serialize};

const WINDOW: usize = 4096;
const MAX_PATTERN: usize = 1024;
const MAX_RULES: usize = 16;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policy {
    rules: Option<Vec<Rule>>,
    once: Option<bool>,
    last_modified: Option<bool>,
    types: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(rename = "match")]
    needle: String,
    replace: String,
    #[serde(skip)]
    pattern: Option<Expression>,
    #[serde(skip)]
    replacement: Option<Expression>,
}

impl Policy {
    pub(crate) fn inherit(&self, parent: &Self) -> Self {
        Self {
            rules: self.rules.as_ref().or(parent.rules.as_ref()).cloned(),
            once: self.once.or(parent.once),
            last_modified: self.last_modified.or(parent.last_modified),
            types: self.types.as_ref().or(parent.types.as_ref()).cloned(),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.rules.as_ref().is_some_and(|rules| !rules.is_empty())
    }

    pub(crate) fn compile(&mut self, program: &Program) -> Result<()> {
        if let Some(types) = &self.types {
            ensure!(
                types.len() <= 32
                    && !types.is_empty()
                    && types.iter().all(|value| value == "*"
                        || (value.len() <= 80
                            && value.split_once('/').is_some_and(|(a, b)| !a.is_empty()
                                && !b.is_empty()
                                && value
                                    .bytes()
                                    .all(|byte| byte.is_ascii_alphanumeric()
                                        || b"/.+-_".contains(&byte))))),
                "invalid substitution media types"
            );
        }
        if let Some(rules) = &mut self.rules {
            ensure!(rules.len() <= MAX_RULES, "too many substitution rules");
            for rule in rules {
                let pattern = program.compile(&rule.needle, Phase::Response)?;
                ensure!(
                    pattern
                        .literal()
                        .is_none_or(|v| (1..=MAX_PATTERN).contains(&v.len())),
                    "invalid substitution match length"
                );
                rule.pattern = Some(pattern);
                rule.replacement = Some(program.compile(&rule.replace, Phase::Response)?);
            }
        }
        Ok(())
    }

    pub(crate) fn needs_evaluation(&self) -> bool {
        self.rules.iter().flatten().any(|rule| {
            [&rule.pattern, &rule.replacement]
                .into_iter()
                .flatten()
                .any(|expr| expr.literal().is_none())
        })
    }

    pub(crate) fn applies<B>(&self, response: &Response<B>) -> bool {
        let headers = response.headers();
        self.enabled()
            && (crate::response_fields::accepts_trailers(response.status()))
            && response.status() != StatusCode::PARTIAL_CONTENT
            && !headers.contains_key(CONTENT_ENCODING)
            && !headers.contains_key(CONTENT_RANGE)
            && !headers.get_all(CACHE_CONTROL).iter().any(|entry| {
                entry.to_str().is_ok_and(|entry| {
                    entry
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("no-transform"))
                })
            })
            && headers
                .get(CONTENT_LENGTH)
                .is_none_or(|header| header != "0")
            && headers
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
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

    pub(crate) fn prepare(
        &self,
        mut evaluation: Option<&mut Evaluation<'_>>,
        head: bool,
    ) -> Result<Option<Prepared>, ()> {
        let mut rules = Vec::new();
        for rule in self.rules.iter().flatten() {
            let mut expand = |expression: &Option<Expression>| {
                let expression = expression.as_ref().expect("compiled substitution");
                if let Some(value) = expression.literal() {
                    return Ok(value.clone());
                }
                expression.evaluate(evaluation.as_deref_mut().ok_or(())?)
            };
            let needle = expand(&rule.pattern)?;
            if needle.is_empty() {
                continue;
            }
            let replacement = if head {
                Bytes::new()
            } else {
                expand(&rule.replacement)?
            };
            if needle.len() > MAX_PATTERN || replacement.len() > WINDOW {
                return Err(());
            }
            rules.push(Pair(needle, replacement));
        }
        if rules.is_empty() {
            return Ok(None);
        }
        Ok(Some(Prepared {
            rules,
            once: self.once.unwrap_or(true),
            last_modified: self.last_modified == Some(true),
        }))
    }
}

pub(crate) struct Prepared {
    rules: Vec<Pair>,
    once: bool,
    last_modified: bool,
}

impl Prepared {
    pub(crate) fn apply(self, response: &mut Response<ProxyBody>, head: bool, limit: u64) {
        let headers = response.headers_mut();
        headers.remove(CONTENT_LENGTH);
        headers.remove(ACCEPT_RANGES);
        for name in ["content-md5", "content-digest", "repr-digest", "digest"] {
            headers.remove(name);
        }
        if !self.last_modified {
            headers.remove(LAST_MODIFIED);
            headers.remove(ETAG);
        } else {
            crate::representation::weaken_etag(headers);
        }
        if !head {
            let body = std::mem::replace(response.body_mut(), crate::body::full(""));
            *response.body_mut() = stream(body, self.rules, self.once, limit);
        }
    }
}

struct Pair(Bytes, Bytes);

fn stream(body: ProxyBody, rules: Vec<Pair>, once: bool, limit: u64) -> ProxyBody {
    let state = StreamState {
        body,
        rules,
        once,
        seen: 0,
        limit,
        produced: 0,
        input: Bytes::new(),
        window: Vec::with_capacity(WINDOW),
        cursor: 0,
        end: false,
        footer: None,
    };
    StreamBody::new(futures_util::stream::unfold(
        Some(state),
        |state| async move {
            let mut state = state?;
            match state.step().await {
                Ok(Some(frame)) => Some((Ok(frame), Some(state))),
                Ok(None) => None,
                Err(error) => Some((Err(error), None)),
            }
        },
    ))
    .boxed_unsync()
}

struct StreamState {
    body: ProxyBody,
    rules: Vec<Pair>,
    once: bool,
    seen: u16,
    limit: u64,
    produced: u64,
    input: Bytes,
    window: Vec<u8>,
    cursor: usize,
    end: bool,
    footer: Option<Frame<Bytes>>,
}

impl StreamState {
    async fn step(&mut self) -> Result<Option<Frame<Bytes>>, crate::body::BoxError> {
        loop {
            if self.cursor != 0 {
                self.window.drain(..self.cursor);
                self.cursor = 0;
            }
            if self.input.is_empty() && !self.end {
                match self.body.frame().await.transpose()? {
                    Some(frame) => match frame.into_data() {
                        Ok(bytes) => self.input = bytes,
                        Err(frame) => {
                            self.footer = Some(frame);
                            self.end = true;
                        }
                    },
                    None => self.end = true,
                }
            }
            let copied = self.input.len().min(WINDOW - self.window.len());
            self.window.extend_from_slice(&self.input[..copied]);
            self.input.advance(copied);
            if self.end && self.window.is_empty() {
                return Ok(self.footer.take());
            }
            let output = self.scan()?;
            if !output.is_empty() {
                return Ok(Some(Frame::data(output.into())));
            }
            tokio::task::consume_budget().await;
        }
    }

    fn scan(&mut self) -> Result<Vec<u8>, crate::body::BoxError> {
        let mut output = Vec::new();
        'window: while self.cursor < self.window.len() && output.len() < WINDOW {
            let left = &self.window[self.cursor..];
            let mut piece = &left[..1];
            let mut take = 1;
            for (index, Pair(needle, replacement)) in self.rules.iter().enumerate() {
                if self.once && self.seen & (1 << index) != 0 {
                    continue;
                }
                let compared = needle.len().min(left.len());
                if !left[..compared].eq_ignore_ascii_case(&needle[..compared]) {
                    continue;
                }
                if compared < needle.len() {
                    if !self.end {
                        break 'window;
                    }
                    continue;
                }
                self.seen |= 1 << index;
                piece = replacement;
                take = needle.len();
                break;
            }
            self.produced += piece.len() as u64;
            if self.produced > self.limit {
                return Err("substitution output limit".into());
            }
            output.extend_from_slice(piece);
            self.cursor += take;
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn split_matches_are_bounded_and_single_use_is_per_rule() {
        let body = StreamBody::new(futures_util::stream::iter([
            Ok(Frame::data(Bytes::from_static(b"A TO"))),
            Ok(Frame::data(Bytes::from_static(b"K"))),
            Ok(Frame::data(Bytes::from_static(b"en TOken TO"))),
            Ok(Frame::data(Bytes::from_static(b"Other ending T"))),
        ]))
        .boxed_unsync();
        let filtered = stream(
            body,
            vec![
                Pair(Bytes::from_static(b"token"), Bytes::from_static(b"#")),
                Pair(
                    Bytes::from_static(b"toother"),
                    Bytes::from_static(b"second"),
                ),
            ],
            true,
            1024,
        );
        assert_eq!(
            filtered.collect().await.unwrap().to_bytes(),
            "A # TOken second ending T"
        );
    }
}
