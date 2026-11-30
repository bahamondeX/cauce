//! HTTP scope resolution before any route or policy is published.
use crate::{config::Config, headers, routing};
use anyhow::{ensure, Result};
use hyper::header::HeaderValue;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

pub(crate) struct DeclaredConfig(pub Config);
struct EffectiveConfig {
    config: Config,
    explanation: Option<Value>,
}
pub(crate) struct CompiledConfig {
    pub effective: Config,
    pub routes: routing::Routes,
    pub explanation: Option<Value>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ListMerge {
    #[default]
    On,
    Off,
    Merge,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(try_from = "String", into = "String")]
pub(crate) enum DefaultType {
    Reset,
    Value(HeaderValue),
}

impl TryFrom<String> for DefaultType {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value == "default" {
            return Ok(Self::Reset);
        }
        if value.len() > 256
            || !value.contains('/')
            || !value.bytes().all(|b| (32..=126).contains(&b))
        {
            return Err("default_type requires an ASCII media type or default");
        }
        Ok(Self::Value(
            HeaderValue::from_str(&value).map_err(|_| "invalid default_type")?,
        ))
    }
}

impl From<DefaultType> for String {
    fn from(value: DefaultType) -> Self {
        match value {
            DefaultType::Reset => "default".into(),
            DefaultType::Value(value) => value.to_str().expect("validated ASCII media type").into(),
        }
    }
}

impl DefaultType {
    pub(crate) fn value(&self) -> Option<&HeaderValue> {
        match self {
            Self::Reset => None,
            Self::Value(value) => Some(value),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct HttpPolicy {
    #[serde(skip_serializing_if = "Option::is_none")]
    response_add: Option<headers::Additions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_add_inherit: Option<ListMerge>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) response_trailers: Option<headers::Additions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_trailers_inherit: Option<ListMerge>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expires: Option<crate::response_fields::Expiry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) default_type: Option<DefaultType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access: Option<Box<crate::access::Policy>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) authentication: Option<Box<crate::authentication::Policy>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mirror: Option<Box<crate::authentication::Setting<crate::subrequest::Mirror>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) addition: Option<Box<crate::authentication::Setting<crate::addition::Policy>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) substitution: Option<Box<crate::substitution::Policy>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ssi: Option<Box<crate::ssi::Policy>>,
    #[serde(skip)]
    pub(crate) representation: crate::representation::Plan,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) upstream: Option<crate::upstream_policy::DeclaredUpstreamPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) memcached: Option<Box<crate::memcached::Settings>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) upstream_response_headers: Option<Box<headers::UpstreamVisibility>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error_pages: Option<crate::execution::ErrorPages>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) recursive_error_pages: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) intercept_errors: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) trust_upstream_redirect: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) index: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) random_index: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) autoindex: Option<crate::static_files::autoindex::Settings>,
}

#[derive(Clone, Copy, Default)]
enum Origin {
    #[default]
    NativeDefault,
    Http,
    Server,
    Location(usize),
}

impl Origin {
    fn describe(self, config: &Config, index: usize) -> Value {
        match self {
            Self::NativeDefault => json!({"scope": "default"}),
            Self::Http => json!({"scope": "http"}),
            Self::Server => json!({"scope": "server", "id": config.routes[index].host}),
            Self::Location(id) => json!({"scope": "location", "id": config.routes[id].id}),
        }
    }
}

#[derive(Clone, Default)]
struct Scope {
    additions: Option<headers::Additions>,
    addition_origins: Vec<Origin>,
    mode: ListMerge,
    mode_origin: Origin,
    trailers: Option<headers::Additions>,
    trailer_mode: ListMerge,
    expires: Option<crate::response_fields::Expiry>,
    default_type: Option<DefaultType>,
    type_origin: Origin,
    access: Option<Box<crate::access::Policy>>,
    access_origin: Origin,
    authentication: Option<Box<crate::authentication::Policy>>,
    mirror: Option<Box<crate::authentication::Setting<crate::subrequest::Mirror>>>,
    addition: Option<Box<crate::authentication::Setting<crate::addition::Policy>>>,
    substitution: Option<Box<crate::substitution::Policy>>,
    ssi: Option<Box<crate::ssi::Policy>>,
    upstream: Option<crate::upstream_policy::DeclaredUpstreamPolicy>,
    memcached: Option<Box<crate::memcached::Settings>>,
    upstream_origin: Origin,
    upstream_response_headers: Option<Box<headers::UpstreamVisibility>>,
    error_pages: Option<crate::execution::ErrorPages>,
    recursive_error_pages: Option<bool>,
    intercept_errors: Option<bool>,
    trust_upstream_redirect: Option<bool>,
    index: Option<Vec<String>>,
    random_index: Option<bool>,
    autoindex: Option<crate::static_files::autoindex::Settings>,
}

impl Scope {
    fn child(&self, local: &HttpPolicy, origin: Origin, explain: bool) -> Result<Self> {
        let mode = local.response_add_inherit.unwrap_or(self.mode);
        let trailer_mode = local.response_trailers_inherit.unwrap_or(self.trailer_mode);
        let trailers = match (&local.response_trailers, &self.trailers, trailer_mode) {
            (Some(local), Some(parent), ListMerge::Merge) => Some(local.append(parent)?),
            (Some(local), _, _) => Some(local.clone()),
            (None, _, ListMerge::Off) => None,
            (None, parent, _) => parent.clone(),
        };
        let (additions, origins) = match (&local.response_add, &self.additions, mode) {
            (Some(local), Some(parent), ListMerge::Merge) => {
                let mut origins = Vec::new();
                if explain {
                    origins.push(origin);
                    origins.extend_from_slice(&self.addition_origins);
                }
                (Some(local.append(parent)?), origins)
            }
            (Some(local), _, _) => (
                Some(local.clone()),
                explain.then_some(origin).into_iter().collect(),
            ),
            (None, _, ListMerge::Off) => (None, Vec::new()),
            (None, parent, _) => (parent.clone(), self.addition_origins.clone()),
        };
        Ok(Self {
            upstream_response_headers: match (
                &local.upstream_response_headers,
                &self.upstream_response_headers,
            ) {
                (Some(local), Some(parent)) => {
                    let mut effective = local.clone();
                    effective.inherit(parent);
                    Some(effective)
                }
                (Some(local), None) => Some(local.clone()),
                (None, parent) => parent.clone(),
            },
            additions,
            addition_origins: origins,
            mode,
            trailers,
            trailer_mode,
            expires: local.expires.as_ref().or(self.expires.as_ref()).cloned(),
            mode_origin: local
                .response_add_inherit
                .map_or(self.mode_origin, |_| origin),
            default_type: local
                .default_type
                .as_ref()
                .or(self.default_type.as_ref())
                .cloned(),
            type_origin: local
                .default_type
                .as_ref()
                .map_or(self.type_origin, |_| origin),
            access: match (&local.access, &self.access) {
                (Some(local), Some(parent)) => {
                    let mut effective = local.clone();
                    effective.inherit_rules(parent);
                    effective.validate()?;
                    Some(effective)
                }
                (local, parent) => local.as_ref().or(parent.as_ref()).cloned(),
            },
            access_origin: local.access.as_ref().map_or(self.access_origin, |_| origin),
            authentication: match (&local.authentication, &self.authentication) {
                (Some(local), Some(parent)) => Some(Box::new(local.inherit(parent))),
                (local, parent) => local.as_ref().or(parent.as_ref()).cloned(),
            },
            mirror: local.mirror.as_ref().or(self.mirror.as_ref()).cloned(),
            addition: match (local.addition.as_deref(), self.addition.as_deref()) {
                (
                    Some(crate::authentication::Setting::Enabled(local)),
                    Some(crate::authentication::Setting::Enabled(parent)),
                ) => Some(Box::new(crate::authentication::Setting::Enabled(
                    local.inherit(parent),
                ))),
                _ => local.addition.as_ref().or(self.addition.as_ref()).cloned(),
            },
            substitution: match (&local.substitution, &self.substitution) {
                (Some(local), Some(parent)) => Some(Box::new(local.inherit(parent))),
                (local, parent) => local.as_ref().or(parent.as_ref()).cloned(),
            },
            ssi: match (&local.ssi, &self.ssi) {
                (Some(local), Some(parent)) => Some(Box::new(local.inherit(parent))),
                (local, parent) => local.as_ref().or(parent.as_ref()).cloned(),
            },
            upstream: match (local.upstream, self.upstream) {
                (Some(local), Some(parent)) => Some(local.inherit(parent)),
                (local, parent) => local.or(parent),
            },
            memcached: crate::memcached::Settings::inherit(
                local.memcached.as_deref(),
                self.memcached.as_deref(),
            ),
            upstream_origin: local
                .upstream
                .as_ref()
                .map_or(self.upstream_origin, |_| origin),
            error_pages: local
                .error_pages
                .as_ref()
                .or(self.error_pages.as_ref())
                .cloned(),
            recursive_error_pages: local.recursive_error_pages.or(self.recursive_error_pages),
            intercept_errors: local.intercept_errors.or(self.intercept_errors),
            trust_upstream_redirect: local
                .trust_upstream_redirect
                .or(self.trust_upstream_redirect),
            index: local.index.as_ref().or(self.index.as_ref()).cloned(),
            random_index: local.random_index.or(self.random_index),
            autoindex: match (local.autoindex, self.autoindex) {
                (Some(local), Some(parent)) => Some(local.inherit(parent)),
                (local, parent) => local.or(parent),
            },
        })
    }
}

impl DeclaredConfig {
    pub(crate) fn compile(self, explain: bool) -> Result<CompiledConfig> {
        let EffectiveConfig {
            mut config,
            explanation,
        } = resolve(self.0, explain)?;
        if let Some(storage) = &config.upstream_storage {
            storage.validate()?;
        }
        let clear_http1: HashSet<_> = config
            .upstreams
            .iter()
            .filter(|upstream| {
                upstream.protocol == crate::config::UpstreamProtocol::Http1
                    && upstream.tls.is_none()
            })
            .map(|upstream| upstream.id.as_str())
            .collect();
        for route in &mut config.routes {
            let composed_addition = route
                .http_policy
                .addition
                .as_deref()
                .and_then(crate::authentication::Setting::enabled)
                .is_some_and(crate::addition::Policy::active)
                && (route.cache.is_some() || route.compression.is_some());
            let substitution = route
                .http_policy
                .substitution
                .as_deref()
                .is_some_and(crate::substitution::Policy::enabled);
            let ssi = route
                .http_policy
                .ssi
                .as_ref()
                .is_some_and(|policy| policy.enabled == Some(true));
            route.http_policy.representation = crate::representation::Plan {
                private_output: composed_addition || substitution || ssi,
                whole_input: composed_addition || substitution || ssi,
            };
            if let Some(mirror) = route
                .http_policy
                .mirror
                .as_deref()
                .and_then(crate::authentication::Setting::enabled)
            {
                if let Some(max_bytes) = mirror.body_limit() {
                    ensure!(
                        max_bytes <= config.limits.max_body_bytes
                            && !route.upstreams.is_empty() && route.cache.is_none()
                            && route.http_policy.upstream.is_none_or(|policy| !policy.buffers_request()),
                        "body mirroring requires a bounded uncached upstream route with one request buffer"
                    );
                }
            }
            ensure!(
                route.cache.is_none()
                    || (route.http_policy.trust_upstream_redirect != Some(true)
                        && route.http_policy.intercept_errors != Some(true)
                        && route
                            .http_policy
                            .authentication
                            .as_ref()
                            .is_none_or(|policy| !policy.enabled())),
                "terminal upstream handling or authentication requires an uncached source route"
            );
            if let Some(policy) = route
                .http_policy
                .upstream
                .filter(|_| !route.upstreams.is_empty())
            {
                let policy = policy.compile(&config.limits)?;
                ensure!(
                    policy.application_header_bytes.is_none() || route.application.is_some(),
                    "application_header_bytes requires a CGI-style application route"
                );
                ensure!(
                    policy.read_idle_mode == crate::upstream_policy::ReadIdleMode::Native
                        || route.application.is_some(),
                    "nginx_1_30_8 read idle timing requires an application route"
                );
                if policy.http1_wire_idle {
                    ensure!(
                        route
                            .upstreams
                            .iter()
                            .all(|id| clear_http1.contains(id.as_str())),
                        "HTTP/1 wire-idle timing requires clear HTTP/1 upstreams"
                    );
                    ensure!(
                        policy.wire_read_idle || policy.wire_write_idle,
                        "HTTP/1 wire-idle timing requires a read or write idle duration"
                    );
                }
                if let Some(buffer) = policy.request_buffer {
                    buffer.validate_storage(config.upstream_storage.as_ref())?;
                    ensure!(
                        route
                            .application
                            .as_ref()
                            .is_none_or(|app| app.request_buffer_bytes.is_none()),
                        "use one application request buffering policy per route"
                    );
                }
                if let Some(buffer) = policy.response_buffer {
                    buffer.validate_storage(config.upstream_storage.as_ref())?;
                    ensure!(
                        route.cache.is_none() && route.compression.is_none(),
                        "buffered responses require cache and compression off on the route"
                    );
                }
                route.upstream_policy = Some(Box::new(policy));
            }
            if route.regex_engine == crate::config::RegexEngine::Pcre2 {
                ensure!(
                    route.path_match.is_regex(),
                    "PCRE2 requires a regex location"
                );
                let source = route.path_pattern.as_deref().unwrap_or_default();
                route.pcre = Some(
                    crate::pcre::Pattern::compile(
                        source,
                        route.path_match == crate::config::PathMatch::RegexInsensitive,
                    )
                    .map_err(anyhow::Error::msg)?,
                );
            }
        }
        let regex_servers =
            routing::ServerName::compile(&config.regex_server_names, &config.routes)?;
        config.variable_program = crate::expression::Program::build(
            &config.variables,
            &config.maps,
            config
                .routes
                .iter()
                .filter_map(|route| route.pcre.as_ref())
                .flat_map(crate::pcre::Pattern::names)
                .chain(regex_servers.iter().flat_map(routing::ServerName::names))
                .map(str::to_owned),
            config
                .routes
                .iter()
                .filter_map(|route| route.http_policy.authentication.as_ref()?.request())
                .flat_map(crate::authentication::RequestPolicy::assignments)
                .map(|(name, _)| name.to_owned())
                .collect(),
        )?;
        for route in &mut config.routes {
            if let Some(source) = &route.memcached_key {
                let policy = route
                    .upstream_policy
                    .as_deref()
                    .copied()
                    .unwrap_or_else(|| {
                        crate::upstream_policy::UpstreamPolicy::defaults(&config.limits)
                    });
                route.memcached = Some(Box::new(crate::memcached::Route::compile(
                    source,
                    &config.variable_program,
                    route.http_policy.memcached.as_deref(),
                    policy,
                    &config.limits,
                )?));
            }
            if let Some(policy) = &mut route.http_policy.authentication {
                policy.compile(&config.variable_program)?;
            }
            if let Some(policy) = &mut route.headers {
                policy.compile_expressions(&config.variable_program)?;
            }
            if let Some(trailers) = &mut route.http_policy.response_trailers {
                trailers.validate_trailers()?;
                trailers.compile(&config.variable_program)?;
            }
            if let Some(substitution) = &mut route.http_policy.substitution {
                substitution.compile(&config.variable_program)?;
            }
            if let Some(ssi) = &mut route.http_policy.ssi {
                ssi.compile()?;
            }
            if let Some(action) = &mut route.action {
                action.compile_expressions(&config.variable_program)?;
            }
            if let Some(content) = &mut route.content {
                content.compile_expressions(&config.variable_program, &route.http_policy)?;
            }
        }
        config.validate()?;
        let routes = routing::Routes::compile_with_names(&config.routes, regex_servers)?;
        Ok(CompiledConfig {
            effective: config,
            routes,
            explanation,
        })
    }
}

fn resolve(mut config: Config, explain: bool) -> Result<EffectiveConfig> {
    ensure!(config.routes.len() <= 1024, "too many routes");
    let parents = if config.routes.iter().any(|route| route.parent.is_some()) {
        routing::location_parents(&config.routes)?
    } else {
        vec![None; config.routes.len()]
    };
    ensure!(
        config.http_policy.random_index.is_none(),
        "random_index requires a location"
    );
    validate_scoped_policy(&config.http_policy, &config.limits)?;
    for policy in config.server_policies.values() {
        ensure!(
            policy.random_index.is_none(),
            "random_index requires a location"
        );
        validate_scoped_policy(policy, &config.limits)?;
    }
    for route in &config.routes {
        validate_scoped_policy(&route.http_policy, &config.limits)?;
        ensure!(
            route.http_policy.upstream.is_none() || !route.upstreams.is_empty(),
            "location upstream policy requires an upstream route"
        );
    }
    let http = Scope::default().child(&config.http_policy, Origin::Http, explain)?;
    let hostnames: HashSet<_> = config
        .routes
        .iter()
        .map(|route| route.host.as_str())
        .collect();
    for (host, action) in &config.server_rewrites {
        ensure!(
            !host.contains('*') && hostnames.contains(host.as_str()) && action.is_server_rewrite(),
            "server_rewrites requires a declared exact host and a rewrite action"
        );
    }
    let servers = config
        .server_policies
        .iter()
        .map(|(host, policy)| {
            ensure!(
                hostnames.contains(host.as_str()),
                "server policy must identify a declared route host"
            );
            Ok((host.clone(), http.child(policy, Origin::Server, explain)?))
        })
        .collect::<Result<std::collections::BTreeMap<_, _>>>()?;
    let mut scopes = vec![None; config.routes.len()];
    for index in 0..config.routes.len() {
        let root = servers.get(&config.routes[index].host).unwrap_or(&http);
        resolve_location(index, &mut config, &parents, &mut scopes, root, explain)?;
    }
    let explanation = explain.then(|| Value::Array(scopes.iter().enumerate().map(|(index, scope)| {
        let scope = scope.as_ref().expect("compiled location");
        json!({
            "route": config.routes[index].id,
            "response_add_inherit": {"value": scope.mode, "origin": scope.mode_origin.describe(&config, index)},
            "response_add": {"count": scope.additions.as_ref().map_or(0, headers::Additions::len),
                             "origins": scope.addition_origins.iter().map(|o| o.describe(&config, index)).collect::<Vec<_>>()},
            "access": {"origin": scope.access_origin.describe(&config, index)},
            "upstream": {"origin": scope.upstream_origin.describe(&config, index)},
            "default_type": {"origin": scope.type_origin.describe(&config, index),
                             "state": match &scope.default_type {
                                 None => "unset", Some(DefaultType::Reset) => "reset",
                                 Some(DefaultType::Value(_)) => "set"
                             }},
        })
    }).collect()));
    Ok(EffectiveConfig {
        config,
        explanation,
    })
}

fn validate_scoped_policy(policy: &HttpPolicy, limits: &crate::config::Limits) -> Result<()> {
    if let Some(index) = &policy.index {
        crate::static_files::validate_index(index)?;
    }
    if let Some(addition) = &policy.addition {
        addition.validate()?;
    }
    if let Some(mirror) = &policy.mirror {
        mirror.validate()?;
    }
    if let Some(auth) = &policy.authentication {
        auth.validate()?;
    }
    if let Some(pages) = &policy.error_pages {
        pages.validate()?;
    }
    if let Some(access) = &policy.access {
        access.validate()?;
    }
    if let Some(upstream) = &policy.upstream {
        upstream.compile(limits)?;
    }
    if let Some(memcached) = &policy.memcached {
        memcached.validate(limits)?;
    }
    Ok(())
}

fn resolve_location(
    index: usize,
    config: &mut Config,
    parents: &[Option<usize>],
    scopes: &mut [Option<Scope>],
    root: &Scope,
    explain: bool,
) -> Result<()> {
    if scopes[index].is_some() {
        return Ok(());
    }
    let route = if let Some(parent) = parents[index] {
        resolve_location(parent, config, parents, scopes, root, explain)?;
        let [route, parent] = config
            .routes
            .get_disjoint_mut([index, parent])
            .expect("validated location tree");
        if route.headers.is_none() {
            route.headers = parent.headers.clone();
            if let Some(policy) = &mut route.headers {
                policy.response_add = None;
            }
        }
        if route.allow_clients.is_none() {
            route.allow_clients = parent.allow_clients.clone();
        }
        if route.rate_zone.is_none() {
            route.rate_zone = parent.rate_zone.clone();
        }
        route.internal = route.internal.or(parent.internal);
        route
    } else {
        &mut config.routes[index]
    };
    let inherited = parents[index].map_or(root, |i| scopes[i].as_ref().expect("compiled parent"));
    let mut local = std::mem::take(&mut route.http_policy);
    if let Some(legacy) = route
        .headers
        .as_mut()
        .and_then(|policy| policy.response_add.take())
    {
        ensure!(
            local.response_add.is_none(),
            "response additions declared twice on route {}",
            route.id
        );
        local.response_add = Some(legacy);
    }
    let effective = inherited.child(&local, Origin::Location(index), explain)?;
    if let Some(additions) = &effective.additions {
        route
            .headers
            .get_or_insert_with(Default::default)
            .response_add = Some(additions.clone());
    }
    route.http_policy.default_type = effective.default_type.clone();
    route.http_policy.access = effective.access.clone();
    route.http_policy.authentication = effective.authentication.clone();
    route.http_policy.mirror = effective.mirror.clone();
    route.http_policy.addition = effective.addition.clone();
    route.http_policy.substitution = effective.substitution.clone();
    route.http_policy.ssi = effective.ssi.clone();
    route.http_policy.response_trailers = effective.trailers.clone();
    route.http_policy.expires = effective.expires.clone();
    route.http_policy.upstream = effective.upstream;
    route.http_policy.memcached = effective.memcached.clone();
    route.http_policy.upstream_response_headers = effective.upstream_response_headers.clone();
    route.http_policy.error_pages = effective.error_pages.clone();
    route.http_policy.recursive_error_pages = effective.recursive_error_pages;
    route.http_policy.intercept_errors = effective.intercept_errors;
    route.http_policy.trust_upstream_redirect = effective.trust_upstream_redirect;
    route.http_policy.index = effective.index.clone();
    route.http_policy.random_index = effective.random_index;
    route.http_policy.autoindex = effective.autoindex;
    if let Some(content) = &mut route.content {
        content.apply_default_type(effective.default_type.as_ref().and_then(DefaultType::value));
    }
    scopes[index] = Some(effective);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addition(value: &str) -> Value {
        json!({"name": "X-Order", "value": value})
    }

    #[test]
    fn scopes_resolve_out_of_order_and_explain_provenance() {
        let mut config: Config = toml::from_str(include_str!("../examples/cauce.toml")).unwrap();
        let mut location = config.routes[0].clone();
        location.id = "base".into();
        location.path_prefix = "/base".into();
        location.http_policy =
            serde_json::from_value(json!({"response_add": [addition("location")]})).unwrap();
        location.internal = Some(true);
        let mut child = location.clone();
        child.id = "child".into();
        child.parent = Some("base".into());
        child.path_prefix = "/base/child".into();
        child.internal = Some(false);
        child.http_policy = serde_json::from_value(json!({
            "response_add": [addition("child")], "response_add_inherit": "on", "default_type": "default",
        })).unwrap();
        let mut sibling = location.clone();
        sibling.path_prefix = "/base/sibling".into();
        sibling.id = "sibling".into();
        sibling.parent = Some("base".into());
        sibling.http_policy =
            serde_json::from_value(json!({"response_add_inherit": "off"})).unwrap();
        sibling.internal = None;
        config.http_policy = serde_json::from_value(json!({
            "response_add": [addition("http")], "response_add_inherit": "merge",
            "default_type": "application/example",
        }))
        .unwrap();
        config.server_policies.insert(
            location.host.clone(),
            serde_json::from_value(json!({
                "response_add": [addition("server")],
            }))
            .unwrap(),
        );
        config.routes = vec![child, sibling, location];
        let compiled = DeclaredConfig(config).compile(true).unwrap();
        let values = |id: usize| {
            let mut response = hyper::Response::new(());
            if let Some(policy) = &compiled.effective.routes[id].headers {
                policy.apply_response(&mut response);
            }
            response
                .headers()
                .get_all("x-order")
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(values(0), ["child"]);
        assert!(values(1).is_empty());
        assert_eq!(values(2), ["location", "server", "http"]);
        assert_eq!(compiled.effective.routes[0].internal, Some(false));
        assert_eq!(compiled.effective.routes[1].internal, Some(true));
        let explain = compiled.explanation.unwrap();
        assert_eq!(explain[0]["default_type"]["state"], "reset");
        assert_eq!(explain[1]["default_type"]["origin"]["scope"], "http");
        assert_eq!(explain[2]["response_add"]["origins"][1]["scope"], "server");
        assert!(!explain.to_string().contains("application/example"));
    }

    #[test]
    fn unknown_server_policy_cannot_publish() {
        let mut config: Config = toml::from_str(include_str!("../examples/cauce.toml")).unwrap();
        config
            .server_policies
            .insert("undeclared.test".into(), Default::default());
        assert!(DeclaredConfig(config).compile(false).is_err());
    }
}
