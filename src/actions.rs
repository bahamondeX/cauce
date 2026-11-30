//! Compile route actions once and bound their per-request output.
use crate::expression::{Expression, Phase, Program};
use hyper::{header::HeaderValue, http::uri::PathAndQuery, StatusCode};
use regex::bytes::{Captures, Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

const MAX_DESTINATION: usize = 8192;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Query {
    #[default]
    Preserve,
    Replace,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Spec {
    Rewrite {
        target: String,
        pattern: Option<String>,
        #[serde(default)]
        query: Query,
    },
    Redirect {
        status: u16,
        target: String,
        pattern: Option<String>,
        #[serde(default)]
        query: Query,
    },
    RewriteExpression {
        target_expression: String,
        #[serde(default)]
        query: Query,
    },
    RedirectExpression {
        status: u16,
        target_expression: String,
    },
    Named {
        location: String,
    },
}

#[derive(Clone, Debug)]
enum Part {
    Text(String),
    Capture(usize),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "Spec", into = "Spec")]
pub(crate) struct Action {
    spec: Spec,
    pattern: Option<Regex>,
    parts: Vec<Part>,
    expression: Option<Expression>,
    literal_redirect: Option<HeaderValue>,
}

impl PartialEq for Action {
    fn eq(&self, other: &Self) -> bool {
        self.spec == other.spec
    }
}

impl From<Action> for Spec {
    fn from(action: Action) -> Self {
        action.spec
    }
}

fn parts(text: &str, captures: usize) -> Result<Vec<Part>, &'static str> {
    let mut parts = Vec::new();
    let mut rest = text;
    while let Some((initial, next)) = rest.split_once('$') {
        if !initial.is_empty() {
            parts.push(Part::Text(initial.into()));
        }
        match next.as_bytes().first() {
            Some(b'$') => parts.push(Part::Text("$".into())),
            Some(digit @ b'1'..=b'9') if usize::from(*digit - b'0') < captures => {
                if next.as_bytes().get(1).is_some_and(u8::is_ascii_digit) {
                    return Err("route action captures require one digit");
                }
                parts.push(Part::Capture(usize::from(*digit - b'0')));
            }
            _ => return Err("route action requires a known capture or $$"),
        }
        rest = &next[1..];
    }
    if !rest.is_empty() {
        parts.push(Part::Text(rest.into()));
    }
    Ok(parts)
}

impl TryFrom<Spec> for Action {
    type Error = &'static str;

    fn try_from(spec: Spec) -> Result<Self, Self::Error> {
        let (target, pattern) = match &spec {
            Spec::RewriteExpression { .. } => {
                return Ok(Self {
                    spec,
                    pattern: None,
                    parts: Vec::new(),
                    expression: None,
                    literal_redirect: None,
                });
            }
            Spec::RedirectExpression { status, .. } => {
                if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                    return Err("redirect status must be 301, 302, 303, 307 or 308");
                }
                return Ok(Self {
                    spec,
                    pattern: None,
                    parts: Vec::new(),
                    expression: None,
                    literal_redirect: None,
                });
            }
            Spec::Named { location } => {
                if !crate::config::identifier(location) {
                    return Err("invalid named location");
                }
                return Ok(Self {
                    spec,
                    pattern: None,
                    parts: Vec::new(),
                    expression: None,
                    literal_redirect: None,
                });
            }
            Spec::Rewrite {
                target, pattern, ..
            } => (target, pattern),
            Spec::Redirect {
                target,
                pattern,
                status,
                ..
            } => {
                if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                    return Err("redirect status must be 301, 302, 303, 307 or 308");
                }
                (target, pattern)
            }
        };
        if !target.starts_with('/') || target.starts_with("//") || target.len() > 512 {
            return Err("action destination must be an origin-relative path of at most 512 bytes");
        }
        let pattern = pattern
            .as_deref()
            .map(|text| {
                if text.len() > 256 || text.is_empty() {
                    return Err("action pattern must contain 1 to 256 bytes");
                }
                RegexBuilder::new(text)
                    .unicode(false)
                    .nest_limit(32)
                    .size_limit(128 * 1024)
                    .dfa_size_limit(64 * 1024)
                    .build()
                    .map_err(|_| "invalid route action pattern")
            })
            .transpose()?;
        let parts = parts(target, pattern.as_ref().map_or(0, Regex::captures_len))?;
        // Check literal components with a harmless representative capture.
        render(&parts, None, None, Query::Replace, true)
            .map_err(|_| "invalid route action destination")?;
        Ok(Self {
            spec,
            pattern,
            parts,
            expression: None,
            literal_redirect: None,
        })
    }
}

fn render(
    parts: &[Part],
    captures: Option<&Captures<'_>>,
    query: Option<&str>,
    mode: Query,
    validating: bool,
) -> Result<PathAndQuery, ()> {
    fn value<'a>(
        part: &'a Part,
        captures: Option<&Captures<'a>>,
        validating: bool,
    ) -> Result<&'a str, ()> {
        match part {
            Part::Text(text) => Ok(text),
            Part::Capture(_) if validating => Ok("x"),
            Part::Capture(index) => std::str::from_utf8(
                captures
                    .and_then(|captures| captures.get(*index))
                    .map_or(b"", |item| item.as_bytes()),
            )
            .map_err(|_| ()),
        }
    }
    let query = query.filter(|query| mode == Query::Preserve && !query.is_empty());
    let size = parts
        .iter()
        .try_fold(query.map_or(0, |query| 1 + query.len()), |size, part| {
            let total = size + value(part, captures, validating)?.len();
            (total <= MAX_DESTINATION).then_some(total).ok_or(())
        })?;
    // Allocate the exact size and transfer ownership to the URI buffer.
    let mut target = String::with_capacity(size);
    for part in parts {
        target.push_str(value(part, captures, validating)?);
    }
    if let Some(query) = query {
        target.push(if target.contains('?') { '&' } else { '?' });
        target.push_str(query);
    }
    let parsed = PathAndQuery::try_from(target).map_err(|_| ())?;
    if parsed.as_str().len() != size
        || !parsed.path().starts_with('/')
        || !crate::proxy::normal_path(parsed.path())
    {
        return Err(());
    }
    Ok(parsed)
}

pub(crate) enum Outcome<'a> {
    Rewrite(PathAndQuery),
    Redirect(StatusCode, HeaderValue),
    EvaluateRedirect(StatusCode, &'a Expression),
    EvaluateRewrite(&'a Expression, Query),
    Named(&'a str),
}

impl Action {
    pub(crate) fn compile_expressions(&mut self, program: &Program) -> anyhow::Result<()> {
        match &self.spec {
            Spec::RedirectExpression {
                target_expression, ..
            } => {
                let expression = program.compile(target_expression, Phase::Request)?;
                if let Some(literal) = expression.literal() {
                    self.literal_redirect =
                        Some(redirect_header(literal).map_err(|_| {
                            anyhow::anyhow!("invalid redirect expression destination")
                        })?);
                } else {
                    self.expression = Some(expression);
                }
            }
            Spec::RewriteExpression {
                target_expression, ..
            } => {
                let expression = program.compile(target_expression, Phase::Request)?;
                if let Some(literal) = expression.literal() {
                    rewrite_target(literal, None, Query::Replace)
                        .map_err(|_| anyhow::anyhow!("invalid rewrite expression destination"))?;
                }
                self.expression = Some(expression);
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn is_server_rewrite(&self) -> bool {
        matches!(self.spec, Spec::Rewrite { .. })
    }

    pub fn unconditional(&self) -> bool {
        self.pattern.is_none()
    }

    pub fn named(&self) -> Option<&str> {
        match &self.spec {
            Spec::Named { location } => Some(location),
            _ => None,
        }
    }

    pub fn apply(&self, path: &str, args: Option<&str>) -> Result<Option<Outcome<'_>>, ()> {
        let mode = match &self.spec {
            Spec::Named { location } => return Ok(Some(Outcome::Named(location))),
            Spec::RewriteExpression { query, .. } => {
                return Ok(Some(Outcome::EvaluateRewrite(
                    self.expression
                        .as_ref()
                        .expect("compiled rewrite expression"),
                    *query,
                )))
            }
            Spec::RedirectExpression { status, .. } => {
                let status = StatusCode::from_u16(*status).expect("validated redirect status");
                let action = if let Some(literal) = &self.literal_redirect {
                    Outcome::Redirect(status, literal.clone())
                } else {
                    Outcome::EvaluateRedirect(
                        status,
                        self.expression
                            .as_ref()
                            .expect("compiled redirect expression"),
                    )
                };
                return Ok(Some(action));
            }
            Spec::Rewrite { query, .. } | Spec::Redirect { query, .. } => *query,
        };
        let captures = match &self.pattern {
            Some(pattern) => match pattern.captures(path.as_bytes()) {
                Some(captures) => Some(captures),
                None => return Ok(None),
            },
            None => None,
        };
        let target = render(&self.parts, captures.as_ref(), args, mode, false)?;
        let action = match &self.spec {
            Spec::Redirect { status, .. } => Outcome::Redirect(
                StatusCode::from_u16(*status).expect("validated redirect code"),
                HeaderValue::from_str(target.as_str()).map_err(|_| ())?,
            ),
            _ => Outcome::Rewrite(target),
        };
        Ok(Some(action))
    }
}

fn checked_target(value: &[u8]) -> Result<&str, ()> {
    let text = std::str::from_utf8(value).map_err(|_| ())?;
    if value.len() > MAX_DESTINATION
        || !text.starts_with('/')
        || text.starts_with("//")
        || text.contains('#')
    {
        return Err(());
    }
    let uri = PathAndQuery::try_from(text).map_err(|_| ())?;
    if uri.as_str() != text || !crate::proxy::normal_path(uri.path()) {
        return Err(());
    }
    Ok(text)
}

pub(crate) fn redirect_header(value: &[u8]) -> Result<HeaderValue, ()> {
    checked_target(value)?;
    HeaderValue::from_bytes(value).map_err(|_| ())
}

pub(crate) fn rewrite_target(
    value: &[u8],
    args: Option<&str>,
    query: Query,
) -> Result<PathAndQuery, ()> {
    let target = checked_target(value)?;
    let Some(args) = args.filter(|args| query == Query::Preserve && !args.is_empty()) else {
        return PathAndQuery::try_from(target).map_err(|_| ());
    };
    if target.len() + 1 + args.len() > MAX_DESTINATION {
        return Err(());
    }
    let delimiter = if target.contains('?') { '&' } else { '?' };
    PathAndQuery::try_from(format!("{target}{delimiter}{args}")).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_modes_and_capture_safety() {
        let mut spec = Spec::Rewrite {
            target: "/v1/$1?new=1".into(),
            pattern: Some("^/old/(.*)$".into()),
            query: Query::Preserve,
        };
        let action = Action::try_from(spec.clone()).unwrap();
        let Some(Outcome::Rewrite(uri)) = action.apply("/old/test", Some("a=2")).unwrap() else {
            panic!("no rewrite")
        };
        assert_eq!(uri.as_str(), "/v1/test?new=1&a=2");
        assert!(action.apply("/old/%2F", None).is_err());
        assert!(action.apply("/old/..", None).is_err());
        let Spec::Rewrite { query, .. } = &mut spec else {
            unreachable!()
        };
        *query = Query::Replace;
        let action = Action::try_from(spec).unwrap();
        let Some(Outcome::Rewrite(uri)) = action.apply("/old/test", Some("a=2")).unwrap() else {
            panic!("no rewrite")
        };
        assert_eq!(uri.as_str(), "/v1/test?new=1");
    }
}
