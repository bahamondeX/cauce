//! Compiled authorization policy and bounded Basic password verification.
use crate::execution::Destination;
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs::OpenOptions,
    io::Read,
    num::NonZeroU32,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};
use tokio::{
    sync::Semaphore,
    time::{timeout_at, Instant},
};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Satisfy {
    #[default]
    All,
    Any,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(untagged)]
pub(crate) enum Setting<T> {
    Enabled(T),
    Flag(bool),
}

impl<T> Setting<T> {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            !matches!(self, Self::Flag(true)),
            "authorization requires configuration or false"
        );
        Ok(())
    }

    pub(crate) fn enabled(&self) -> Option<&T> {
        match self {
            Self::Enabled(value) => Some(value),
            Self::Flag(_) => None,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) satisfy: Option<Satisfy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    basic: Option<Setting<Basic>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<Setting<RequestPolicy>>,
}

impl Policy {
    pub(crate) fn inherit(&self, parent: &Self) -> Self {
        Self {
            satisfy: self.satisfy.or(parent.satisfy),
            basic: self.basic.as_ref().or(parent.basic.as_ref()).cloned(),
            request: self.request.as_ref().or(parent.request.as_ref()).cloned(),
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if let Some(basic) = &self.basic {
            basic.validate()?;
        }
        if let Some(request) = &self.request {
            request.validate()?;
        }
        Ok(())
    }

    pub(crate) fn basic(&self) -> Option<&Basic> {
        self.basic.as_ref()?.enabled()
    }

    pub(crate) fn request(&self) -> Option<&RequestPolicy> {
        self.request.as_ref()?.enabled()
    }

    pub(crate) fn compile(&mut self, program: &crate::expression::Program) -> Result<()> {
        if let Some(Setting::Enabled(request)) = &mut self.request {
            request.bindings = request
                .spec
                .set
                .iter()
                .map(|(name, source)| {
                    let value = if source == "status" {
                        Source::Status
                    } else {
                        Source::Header(extractable_header(source)?)
                    };
                    Ok((program.authorization_id(name), value))
                })
                .chain(request.spec.set_expression.iter().map(|(name, source)| {
                    Ok((
                        program.authorization_id(name),
                        Source::Expression(crate::expression::Expression::compile_child(source)?),
                    ))
                }))
                .collect::<Result<Vec<_>>>()?
                .into_boxed_slice();
        }
        Ok(())
    }

    pub(crate) fn enabled(&self) -> bool {
        self.basic().is_some() || self.request().is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "RequestSpec", into = "RequestSpec")]
pub(crate) struct RequestPolicy {
    spec: RequestSpec,
    pub(crate) forwarded: Box<[HeaderName]>,
    bindings: Box<[(crate::expression::VariableId, Source)]>,
}

#[derive(Clone, Debug, PartialEq)]
enum Source {
    Status,
    Header(HeaderName),
    Expression(crate::expression::Expression),
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RequestSpec {
    target: Destination,
    #[serde(default)]
    forward_headers: Vec<String>,
    #[serde(default)]
    set: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    set_expression: BTreeMap<String, String>,
}

impl TryFrom<RequestSpec> for RequestPolicy {
    type Error = anyhow::Error;
    fn try_from(spec: RequestSpec) -> Result<Self> {
        ensure!(
            matches!(spec.target, Destination::Path(_))
                && spec.set.len() + spec.set_expression.len() <= 16
                && spec
                    .set
                    .keys()
                    .all(|name| !spec.set_expression.contains_key(name)),
            "auth_request requires an internal URI and at most sixteen assignments"
        );
        let forwarded = forwarded_headers(&spec.forward_headers)?;
        for source in spec.set.values() {
            if source != "status" {
                extractable_header(source)?;
            }
        }
        Ok(Self {
            spec,
            forwarded,
            bindings: Box::default(),
        })
    }
}

impl From<RequestPolicy> for RequestSpec {
    fn from(policy: RequestPolicy) -> Self {
        policy.spec
    }
}

impl RequestPolicy {
    pub(crate) fn target(&self) -> &hyper::http::uri::PathAndQuery {
        let Destination::Path(target) = &self.spec.target else {
            unreachable!()
        };
        target
    }

    pub(crate) fn assignments(&self) -> impl Iterator<Item = (&str, &str)> {
        self.spec
            .set
            .iter()
            .chain(&self.spec.set_expression)
            .map(|(name, source)| (name.as_str(), source.as_str()))
    }

    pub(crate) fn extract(
        &self,
        observed: &crate::subrequest::Observed,
        budget: &mut crate::expression::Budget,
    ) -> Result<Vec<(crate::expression::VariableId, bytes::Bytes)>, ()> {
        self.bindings
            .iter()
            .map(|(id, source)| {
                let value = match source {
                    Source::Status => observed.status.as_str().as_bytes(),
                    Source::Header(name) => assignment_header(&observed.headers, name)?,
                    Source::Expression(expression) => {
                        let value = expression.evaluate_child(observed, budget)?;
                        if value.len() > 4096 || !value.iter().all(|byte| (32..=126).contains(byte))
                        {
                            return Err(());
                        }
                        return Ok((*id, value));
                    }
                };
                Ok((*id, bytes::Bytes::copy_from_slice(value)))
            })
            .collect()
    }

    pub(crate) fn observes_upstream(&self) -> bool {
        self.bindings.iter().any(|(_, source)| matches!(source, Source::Expression(expression) if expression.needs_child_upstream()))
    }
}

pub(crate) fn assignment_header<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> Result<&'a [u8], ()> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().map_or(&[][..], HeaderValue::as_bytes);
    if values.next().is_some()
        || value.len() > 4096
        || !value.iter().all(|byte| (32..=126).contains(byte))
    {
        return Err(());
    }
    Ok(value)
}

pub(crate) fn forwarded_headers(names: &[String]) -> Result<Box<[HeaderName]>> {
    ensure!(names.len() <= 16, "too many subrequest forwarding headers");
    let mut headers = Vec::with_capacity(names.len());
    for name in names {
        let header = HeaderName::from_bytes(name.as_bytes())?;
        ensure!(
            !headers.contains(&header)
                && !matches!(
                    header.as_str(),
                    "host"
                        | "connection"
                        | "content-length"
                        | "transfer-encoding"
                        | "upgrade"
                        | "trailer"
                        | "expect"
                        | "te"
                        | "forwarded"
                        | "proxy-authorization"
                        | "proxy-authenticate"
                        | "x-real-ip"
                        | "x-request-id"
                        | "traceparent"
                        | "tracestate"
                )
                && !["x-forwarded-", "x-accel-", "sec-websocket-", "grpc-"]
                    .iter()
                    .any(|prefix| header.as_str().starts_with(prefix)),
            "invalid subrequest forwarding header"
        );
        headers.push(header);
    }
    Ok(headers.into_boxed_slice())
}

pub(crate) fn extractable_header(name: &str) -> Result<HeaderName> {
    let header = HeaderName::from_bytes(name.as_bytes())?;
    ensure!(
        header.as_str().starts_with("x-") && !header.as_str().starts_with("x-accel-"),
        "authorization assignments accept status or a custom response field"
    );
    Ok(header)
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BasicSpec {
    realm: String,
    users_file: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(try_from = "BasicSpec", into = "BasicSpec")]
pub(crate) struct Basic {
    spec: BasicSpec,
    credentials: Arc<HashMap<String, Credential>>,
    maximum_iterations: NonZeroU32,
    challenge: HeaderValue,
}

impl std::fmt::Debug for Basic {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Basic").finish_non_exhaustive()
    }
}

impl PartialEq for Basic {
    fn eq(&self, other: &Self) -> bool {
        self.spec == other.spec
    }
}

struct Credential {
    iterations: NonZeroU32,
    salt: Vec<u8>,
    digest: [u8; 32],
}

fn credential(line: &str) -> Option<(&str, Credential)> {
    let (user, encoded) = line.split_once(':')?;
    if user.is_empty() || user.len() > 64 || !user.bytes().all(|byte| (33..=126).contains(&byte)) {
        return None;
    }
    let mut parts = encoded.split('$');
    if parts.next()? != "pbkdf2-sha256" {
        return None;
    }
    let iterations: NonZeroU32 = parts.next()?.parse().ok()?;
    let salt = STANDARD.decode(parts.next()?).ok()?;
    let digest = STANDARD.decode(parts.next()?).ok()?.try_into().ok()?;
    if !(100_000..=600_000).contains(&iterations.get())
        || !(16..=64).contains(&salt.len())
        || parts.next().is_some()
    {
        return None;
    }
    Some((
        user,
        Credential {
            iterations,
            salt,
            digest,
        },
    ))
}

impl TryFrom<BasicSpec> for Basic {
    type Error = anyhow::Error;

    fn try_from(spec: BasicSpec) -> Result<Self> {
        ensure!(
            spec.realm.len() <= 128 && spec.realm.bytes().all(|byte| (32..=126).contains(&byte)),
            "invalid Basic authentication realm"
        );
        let realm = spec.realm.replace('\\', "\\\\").replace('"', "\\\"");
        let challenge = HeaderValue::from_str(&format!("Basic realm=\"{realm}\""))?;
        let path = Path::new(&spec.users_file);
        ensure!(
            path.is_absolute(),
            "Basic credential file requires an absolute path"
        );
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .context("open Basic credential file")?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.mode() & 0o077 == 0 && metadata.len() <= 1024 * 1024,
            "Basic credential file must be a private regular file at most one MiB"
        );
        let mut source = String::new();
        file.take(1024 * 1024 + 1)
            .read_to_string(&mut source)
            .context("read Basic credential file")?;
        ensure!(
            source.len() <= 1024 * 1024,
            "Basic credential file exceeds one MiB"
        );
        let mut records = HashMap::new();
        for line in source
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        {
            let (user, credential) = credential(line).context("invalid Basic credential record")?;
            ensure!(
                records.len() < 2048 && records.insert(user.to_owned(), credential).is_none(),
                "duplicate or excessive Basic usernames"
            );
        }
        let maximum_iterations = records
            .values()
            .map(|record| record.iterations)
            .max()
            .context("empty Basic credential file")?;
        Ok(Self {
            spec,
            credentials: Arc::new(records),
            maximum_iterations,
            challenge,
        })
    }
}

impl From<Basic> for BasicSpec {
    fn from(basic: Basic) -> Self {
        basic.spec
    }
}

impl Basic {
    pub(crate) fn challenge(&self) -> HeaderValue {
        self.challenge.clone()
    }

    pub(crate) async fn verify(
        &self,
        headers: &HeaderMap,
        gate: &Arc<Semaphore>,
        deadline: Instant,
    ) -> Result<bool, ()> {
        let mut supplied = headers.get_all(AUTHORIZATION).iter();
        let Some(value) = supplied
            .next()
            .and_then(|value| value.to_str().ok())
            .filter(|value| value.len() <= 2048)
        else {
            return Ok(false);
        };
        let Some((scheme, value)) = value.split_once(' ') else {
            return Ok(false);
        };
        if !scheme.eq_ignore_ascii_case("basic") || supplied.next().is_some() {
            return Ok(false);
        }
        let Ok(decoded) = STANDARD.decode(value) else {
            return Ok(false);
        };
        let Some(colon) = decoded.iter().position(|&byte| byte == b':') else {
            return Ok(false);
        };
        let Ok(user) = std::str::from_utf8(&decoded[..colon]) else {
            return Ok(false);
        };
        let permit = gate.clone().try_acquire_owned().map_err(|_| ())?;
        let credentials = self.credentials.clone();
        let maximum_iterations = self.maximum_iterations;
        let user = user.to_owned();
        timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let found = credentials.get(&user);
                // Spend the same total PBKDF2 iterations for each syntactically
                // valid credential, even when the file mixes work factors.
                const DUMMY_SALT: [u8; 32] = [0; 32];
                const DUMMY_DIGEST: [u8; 32] = [0; 32];
                let (iterations, salt, digest) = match found {
                    Some(record) => (record.iterations, record.salt.as_slice(), &record.digest),
                    None => (maximum_iterations, DUMMY_SALT.as_slice(), &DUMMY_DIGEST),
                };
                let password = &decoded[colon + 1..];
                let verified =
                    pbkdf2::verify(PBKDF2_HMAC_SHA256, iterations, salt, password, digest).is_ok();
                let padding = NonZeroU32::new(maximum_iterations.get() - iterations.get() + 1)
                    .expect("at least one padding iteration");
                let mut unused = [0; 32];
                pbkdf2::derive(
                    PBKDF2_HMAC_SHA256,
                    padding,
                    &DUMMY_SALT,
                    password,
                    &mut unused,
                );
                std::hint::black_box(unused);
                verified && found.is_some()
            }),
        )
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
    }
}
