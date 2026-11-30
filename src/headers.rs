//! Bounded, compiled edits for proxy-managed request and response header maps.
use crate::expression::{Evaluation, Expression, Phase, Program};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::Response;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policy {
    pub request: Edits,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) request_set_expression: Option<RequestExpressions>,
    pub response: Edits,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_pass: Option<FieldList>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_add: Option<Additions>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
struct FieldList(std::sync::Arc<[HeaderName]>);

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum OriginHeaderDefaults {
    Native,
    #[serde(rename = "nginx_1_30_8")]
    Nginx1308,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct UpstreamVisibility {
    defaults: Option<OriginHeaderDefaults>,
    hide: Option<FieldList>,
    pass: Option<FieldList>,
}

impl UpstreamVisibility {
    pub(crate) fn hides_any(&self, protected: &[&str]) -> bool {
        self.hide.as_ref().is_some_and(|hide| {
            hide.0.iter().any(|name| {
                protected.contains(&name.as_str())
                    && !self.pass.as_ref().is_some_and(|pass| pass.0.contains(name))
            })
        })
    }

    pub(crate) fn inherit(&mut self, parent: &Self) {
        self.defaults = self.defaults.or(parent.defaults);
        if self.hide.is_none() {
            self.hide.clone_from(&parent.hide);
        }
        if self.pass.is_none() {
            self.pass.clone_from(&parent.pass);
        }
    }

    /// Cache entries and authorization exports retain the origin representation.
    pub(crate) fn filter(&self, headers: &mut HeaderMap, application: bool, grpc: bool) {
        let mut hide = |name: &HeaderName| {
            if !self.pass.as_ref().is_some_and(|pass| pass.0.contains(name)) {
                headers.remove(name);
            }
        };
        if self.defaults == Some(OriginHeaderDefaults::Nginx1308) && !application {
            hide(&hyper::header::DATE);
            hide(&hyper::header::SERVER);
            if !grpc {
                hide(&HeaderName::from_static("x-pad"));
            }
        }
        if let Some(fields) = &self.hide {
            for name in fields.0.iter() {
                hide(name);
            }
        }
    }
}

impl TryFrom<Vec<String>> for FieldList {
    type Error = &'static str;

    fn try_from(values: Vec<String>) -> Result<Self, Self::Error> {
        if values.len() > 16 {
            return Err("upstream header policy permits at most 16 fields");
        }
        let mut names = Vec::with_capacity(values.len());
        for value in values {
            let name = editable_name(&value)?;
            if names.contains(&name) {
                return Err("duplicate upstream header policy field");
            }
            names.push(name);
        }
        Ok(Self(names.into()))
    }
}

impl From<FieldList> for Vec<String> {
    fn from(value: FieldList) -> Self {
        value.0.iter().map(|name| name.to_string()).collect()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(
    try_from = "BTreeMap<String, String>",
    into = "BTreeMap<String, String>"
)]
pub(crate) struct RequestExpressions(Box<[RequestExpression]>);

#[derive(Clone, Debug, PartialEq)]
struct RequestExpression {
    name: HeaderName,
    source: String,
    expression: Option<Expression>,
}

impl TryFrom<BTreeMap<String, String>> for RequestExpressions {
    type Error = &'static str;

    fn try_from(inputs: BTreeMap<String, String>) -> Result<Self, Self::Error> {
        if inputs.is_empty() || inputs.len() > 16 {
            return Err("request header expression policy requires one to 16 edits");
        }
        let mut entries = Vec::with_capacity(inputs.len());
        let mut seen = HashSet::new();
        for (name, source) in inputs {
            let name = editable_name(&name)?;
            if !seen.insert(name.clone()) {
                return Err("duplicate request header expression name");
            }
            entries.push(RequestExpression {
                name,
                source,
                expression: None,
            });
        }
        Ok(Self(entries.into_boxed_slice()))
    }
}

impl From<RequestExpressions> for BTreeMap<String, String> {
    fn from(value: RequestExpressions) -> Self {
        value
            .0
            .into_vec()
            .into_iter()
            .map(|entry| (entry.name.to_string(), entry.source))
            .collect()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(try_from = "Vec<RawAddition>", into = "Vec<RawAddition>")]
pub(crate) struct Additions(Box<[Addition]>);

#[derive(Clone, Debug, PartialEq)]
struct Addition {
    name: HeaderName,
    value: HeaderValue,
    value_expression: Option<String>,
    expression: Option<Expression>,
    always: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawAddition {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value_expression: Option<String>,
    #[serde(default)]
    always: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(try_from = "RawEdits", into = "RawEdits")]
pub(crate) struct Edits {
    set: Vec<(HeaderName, HeaderValue)>,
    remove: Vec<HeaderName>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct RawEdits {
    set: BTreeMap<String, String>,
    remove: Vec<String>,
}

fn editable_name(value: &str) -> Result<HeaderName, &'static str> {
    if value.len() > 64 {
        return Err("header policy name must contain at most 64 bytes");
    }
    let name =
        HeaderName::from_bytes(value.as_bytes()).map_err(|_| "invalid header policy name")?;
    let key = name.as_str();
    if matches!(
        key,
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "content-length"
            | "content-type"
            | "content-encoding"
            | "trailer"
            | "te"
            | "upgrade"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "forwarded"
            | "x-real-ip"
            | "x-request-id"
            | "traceparent"
            | "tracestate"
            | "baggage"
    ) || ["x-forwarded-", "x-accel-", "grpc-", "sec-websocket-"]
        .iter()
        .any(|prefix| key.starts_with(prefix))
    {
        return Err("header policy cannot edit a proxy-owned or protocol header");
    }
    Ok(name)
}

fn editable_value(value: &str) -> Result<HeaderValue, &'static str> {
    if !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err("header policy values must use printable ASCII");
    }
    let mut value = HeaderValue::from_str(value).map_err(|_| "invalid header policy value")?;
    value.set_sensitive(true);
    Ok(value)
}

impl TryFrom<Vec<RawAddition>> for Additions {
    type Error = &'static str;

    fn try_from(entries: Vec<RawAddition>) -> Result<Self, Self::Error> {
        if entries.len() > 16 {
            return Err("response header policy permits at most 16 additions");
        }
        let mut additions = Vec::with_capacity(entries.len());
        for raw in entries {
            if raw.value.is_some() == raw.value_expression.is_some() {
                return Err("response addition requires exactly one of value or value_expression");
            }
            additions.push(Addition {
                name: editable_name(&raw.name)?,
                value: editable_value(raw.value.as_deref().unwrap_or_default())?,
                value_expression: raw.value_expression,
                expression: None,
                always: raw.always,
            });
        }
        Ok(Self(additions.into_boxed_slice()))
    }
}

impl From<Additions> for Vec<RawAddition> {
    fn from(additions: Additions) -> Self {
        additions
            .0
            .into_vec()
            .into_iter()
            .map(|entry| RawAddition {
                name: entry.name.to_string(),
                value: entry
                    .value_expression
                    .is_none()
                    .then(|| entry.value.to_str().expect("validated ASCII").to_owned()),
                value_expression: entry.value_expression,
                always: entry.always,
            })
            .collect()
    }
}

impl Additions {
    pub(crate) fn compile(&mut self, program: &Program) -> anyhow::Result<()> {
        for entry in &mut self.0 {
            if let Some(source) = &entry.value_expression {
                let expression = program.compile(source, Phase::Response)?;
                if let Some(literal) = expression.literal() {
                    entry.value = expanded_value(literal)
                        .map_err(|_| anyhow::anyhow!("invalid response expression value"))?;
                } else {
                    entry.expression = Some(expression);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn validate_trailers(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.0
                .iter()
                .all(|entry| entry.name.as_str().starts_with("x-")),
            "only custom x- response trailers can be configured"
        );
        Ok(())
    }

    pub(crate) fn needs_evaluation(&self) -> bool {
        self.0.iter().any(|entry| entry.expression.is_some())
    }

    pub(crate) fn trailer_fields(
        &self,
        mut evaluation: Option<&mut Evaluation<'_>>,
        status: hyper::StatusCode,
    ) -> Result<HeaderMap, ()> {
        let mut fields = HeaderMap::new();
        let mut size = 0;
        for entry in self
            .0
            .iter()
            .filter(|entry| entry.always || response_add_status(status))
        {
            let value = match &entry.expression {
                Some(expression) => {
                    expanded_value(&expression.evaluate(evaluation.as_deref_mut().ok_or(())?)?)?
                }
                None => entry.value.clone(),
            };
            if !value.is_empty() {
                size += entry.name.as_str().len() + value.len() + 4;
                if size > 4096 {
                    return Err(());
                }
                fields.append(entry.name.clone(), value);
            }
        }
        Ok(fields)
    }
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn append(&self, inherited: &Self) -> anyhow::Result<Self> {
        anyhow::ensure!(
            self.len() + inherited.len() <= 16,
            "merged response additions exceed 16 edits"
        );
        Ok(Self(
            self.0.iter().chain(inherited.0.iter()).cloned().collect(),
        ))
    }
}

impl Policy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(passed) = &self.response_pass {
            anyhow::ensure!(
                !self
                    .response
                    .set
                    .iter()
                    .any(|(name, _)| passed.0.contains(name)),
                "response pass conflicts with a replacement"
            );
        }
        if let Some(expressions) = &self.request_set_expression {
            anyhow::ensure!(
                expressions.0.len() + self.request.set.len() + self.request.remove.len() <= 16
                    && !expressions
                        .0
                        .iter()
                        .any(|entry| self.request.touches(&[entry.name.as_str()])),
                "request header expressions conflict with existing edits or exceed edit budget"
            );
        }
        if let Some(additions) = &self.response_add {
            let count = self.response.set.len() + self.response.remove.len() + additions.0.len();
            let bytes = self
                .response
                .set
                .iter()
                .map(|(name, value)| name.as_str().len() + value.len() + 4)
                .chain(
                    additions
                        .0
                        .iter()
                        .map(|entry| entry.name.as_str().len() + entry.value.len() + 4),
                )
                .sum::<usize>();
            anyhow::ensure!(
                count <= 16 && bytes <= 4096,
                "response header policy exceeds its edit or byte budget"
            );
        }
        Ok(())
    }

    pub fn response_touches(&self, names: &[&str]) -> bool {
        self.response.touches(names)
            || self.response_add.as_ref().is_some_and(|additions| {
                additions
                    .0
                    .iter()
                    .any(|entry| names.contains(&entry.name.as_str()))
            })
    }

    pub(crate) fn compile_expressions(&mut self, program: &Program) -> anyhow::Result<()> {
        if let Some(passed) = &self.response_pass {
            self.response.remove.retain(|name| !passed.0.contains(name));
        }
        if let Some(expressions) = &mut self.request_set_expression {
            for entry in &mut expressions.0 {
                let expression = program.compile(&entry.source, Phase::PostAccess)?;
                if let Some(literal) = expression.literal() {
                    expanded_value(literal)
                        .map_err(|_| anyhow::anyhow!("invalid request header expression value"))?;
                }
                entry.expression = Some(expression);
            }
        }
        if let Some(additions) = &mut self.response_add {
            additions.compile(program)?;
        }
        Ok(())
    }

    pub(crate) fn prepare_request(
        &self,
        evaluation: &mut Evaluation<'_>,
    ) -> Result<Vec<(&HeaderName, HeaderValue)>, ()> {
        let entries = &self
            .request_set_expression
            .as_ref()
            .expect("request expressions")
            .0;
        let mut used: usize = self
            .request
            .set
            .iter()
            .map(|(name, value)| name.as_str().len() + value.len() + 4)
            .sum();
        let mut edits = Vec::with_capacity(entries.len());
        for entry in entries {
            let expression = entry
                .expression
                .as_ref()
                .expect("compiled request expression");
            let value = match expression.literal() {
                Some(literal) => expanded_value(literal)?,
                None => expanded_value(&expression.evaluate(evaluation)?)?,
            };
            used += entry.name.as_str().len() + value.len() + 4;
            if used > 4096 {
                return Err(());
            }
            edits.push((&entry.name, value));
        }
        Ok(edits)
    }

    pub(crate) fn needs_evaluation(&self) -> bool {
        self.response_add
            .as_ref()
            .is_some_and(Additions::needs_evaluation)
    }

    pub(crate) fn prepare_response(
        &self,
        evaluation: &mut Evaluation<'_>,
        status: hyper::StatusCode,
    ) -> Prepared {
        let entries = self.response_add.as_ref().expect("expression entries");
        Prepared(
            entries
                .0
                .iter()
                .filter(|entry| entry.always || response_add_status(status))
                .filter_map(|entry| entry.expression.as_ref())
                .map(|expression| {
                    expression
                        .evaluate(evaluation)
                        .and_then(|bytes| expanded_value(&bytes))
                })
                .collect(),
        )
    }

    #[cfg(test)]
    pub fn apply_response<B>(&self, response: &mut Response<B>) -> bool {
        self.finish_response(response, None)
            .expect("literal response headers")
    }

    pub(crate) fn finish_response<B>(
        &self,
        response: &mut Response<B>,
        preparation: Option<&Prepared>,
    ) -> Result<bool, ()> {
        let mut changed = self.response.apply(response.headers_mut());
        if let Some(additions) = &self.response_add {
            let selected = response_add_status(response.status());
            let mut expanded = preparation.into_iter().flat_map(|prepared| &prepared.0);
            let mut added_bytes = self
                .response
                .set
                .iter()
                .map(|(name, value)| name.as_str().len() + value.len() + 4)
                .sum::<usize>();
            for entry in &additions.0 {
                if !selected && !entry.always {
                    continue;
                }
                let dynamic = entry
                    .expression
                    .as_ref()
                    .map(|_| expanded.next().expect("prepared expression"));
                let value = match dynamic {
                    Some(value) => value.as_ref().map_err(|_| ())?,
                    None => &entry.value,
                };
                if !value.is_empty() {
                    added_bytes += entry.name.as_str().len() + value.len() + 4;
                    if added_bytes > 4096 {
                        return Err(());
                    }
                    response
                        .headers_mut()
                        .append(entry.name.clone(), value.clone());
                    changed = true;
                }
            }
        }
        Ok(changed)
    }
}

pub(crate) fn response_add_status(status: hyper::StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    )
}

pub(crate) struct Prepared(Vec<Result<HeaderValue, ()>>);

fn expanded_value(bytes: &[u8]) -> Result<HeaderValue, ()> {
    if bytes.len() > 4096 || !bytes.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        return Err(());
    }
    let mut value = HeaderValue::from_bytes(bytes).map_err(|_| ())?;
    value.set_sensitive(true);
    Ok(value)
}

impl TryFrom<RawEdits> for Edits {
    type Error = &'static str;

    fn try_from(raw: RawEdits) -> Result<Self, Self::Error> {
        if raw.set.len() + raw.remove.len() > 16 {
            return Err("header policy permits at most 16 edits per direction");
        }
        let mut edits = Self::default();
        let mut seen = HashSet::new();
        let mut bytes = 0;
        for (key, value) in raw.set {
            let name = editable_name(&key)?;
            if !seen.insert(name.clone()) {
                return Err("duplicate header policy name");
            }
            bytes += name.as_str().len() + value.len() + 4;
            if bytes > 4096 {
                return Err("header policy values exceed 4 KiB per direction");
            }
            let value = editable_value(&value)?;
            edits.set.push((name, value));
        }
        for key in raw.remove {
            let name = editable_name(&key)?;
            if !seen.insert(name.clone()) {
                return Err("duplicate header policy name");
            }
            edits.remove.push(name);
        }
        Ok(edits)
    }
}

impl From<Edits> for RawEdits {
    fn from(value: Edits) -> Self {
        Self {
            set: value
                .set
                .into_iter()
                .map(|(name, value)| {
                    (
                        name.to_string(),
                        value.to_str().expect("validated ASCII").to_owned(),
                    )
                })
                .collect(),
            remove: value
                .remove
                .into_iter()
                .map(|name| name.to_string())
                .collect(),
        }
    }
}

impl Edits {
    pub fn touches(&self, names: &[&str]) -> bool {
        self.set
            .iter()
            .map(|(name, _)| name)
            .chain(&self.remove)
            .any(|name| names.contains(&name.as_str()))
    }

    pub fn apply(&self, headers: &mut HeaderMap) -> bool {
        for name in &self.remove {
            headers.remove(name);
        }
        for (name, value) in &self.set {
            headers.insert(name.clone(), value.clone());
        }
        !self.set.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_visibility_uses_independent_lists_and_preserves_repeated_fields() {
        let parent: UpstreamVisibility = serde_json::from_value(serde_json::json!({
            "defaults": "nginx_1_30_8",
            "hide": ["x-private", "x-repeated"],
            "pass": ["server", "X-Repeated"]
        }))
        .unwrap();
        let mut child: UpstreamVisibility = serde_json::from_value(serde_json::json!({
            "pass": ["X-Repeated"]
        }))
        .unwrap();
        child.inherit(&parent);
        assert!(child.hides_any(&["x-private"]));
        assert!(!child.hides_any(&["x-repeated"]));
        let mut origin = HeaderMap::new();
        for (name, value) in [
            ("server", "origin"),
            ("x-pad", "padding"),
            ("x-private", "private"),
            ("x-repeated", "one"),
            ("x-repeated", "two"),
        ] {
            origin.append(name, HeaderValue::from_static(value));
        }
        let mut proxy = origin.clone();
        child.filter(&mut proxy, false, false);
        assert!(!proxy.contains_key("server"));
        assert!(!proxy.contains_key("x-pad"));
        assert!(!proxy.contains_key("x-private"));
        let repeated: Vec<_> = proxy.get_all("x-repeated").iter().collect();
        assert_eq!(repeated, [&"one", &"two"]);
        let mut grpc = origin.clone();
        child.filter(&mut grpc, false, true);
        assert!(grpc.contains_key("x-pad"));
        assert!(!grpc.contains_key("server"));
        parent.filter(&mut origin, true, false);
        assert!(origin.contains_key("server"));
        assert!(origin.contains_key("x-pad"));
        assert!(!origin.contains_key("x-private"));
    }

    #[test]
    fn additions_use_the_same_protocol_ownership_and_value_guards() {
        for (name, value) in [
            ("Content-Length", "1"),
            ("Grpc-Status", "0"),
            ("X-Test", "bad\r\nline"),
        ] {
            assert!(Additions::try_from(vec![RawAddition {
                name: name.into(),
                value: Some(value.into()),
                value_expression: None,
                always: true
            }])
            .is_err());
        }
    }

    #[test]
    fn policies_protect_protocol_identity_and_budgets() {
        for key in [
            "Content-Length",
            "X-Forwarded-For",
            "TrAcEpArEnT",
            "Sec-WebSocket-Accept",
            "grpc-status",
            ":authority",
        ] {
            assert!(editable_name(key).is_err(), "{key}");
        }
        for set in [
            BTreeMap::from([("x-valid".into(), "invalid\r\nheader".into())]),
            BTreeMap::from([("x-valid".into(), "a".repeat(4097))]),
            (0..17).map(|n| (format!("x-{n}"), "1".into())).collect(),
        ] {
            assert!(Edits::try_from(RawEdits {
                set,
                ..RawEdits::default()
            })
            .is_err());
        }
        assert!(Edits::try_from(RawEdits {
            set: BTreeMap::from([("X-Tenant".into(), "a".into())]),
            remove: vec!["x-tenant".into()],
        })
        .is_err());
    }
}
