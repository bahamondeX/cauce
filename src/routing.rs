//! Immutable host and path indexes compiled once per validated configuration.
use crate::{
    config::{PathMatch, Route},
    pcre,
};
use anyhow::{ensure, Result};
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{btree_map::Entry, BTreeMap, HashMap};

const REGEXES_PER_HOST: usize = 16;
const REGEXES_PER_CONFIG: usize = 128;
const LOCATION_DEPTH: usize = 16;

pub struct Routes {
    single: bool,
    #[expect(
        clippy::box_collection,
        reason = "avoid an inline map without named locations"
    )]
    named: Option<Box<HashMap<String, HashMap<String, usize>>>>,
    hosts: HashMap<String, Host>,
    regex_hosts: Box<[ServerName]>,
    #[expect(
        clippy::box_collection,
        reason = "one pointer when nested routing is unused"
    )]
    nested: Option<Box<HashMap<usize, Host>>>,
    #[expect(
        clippy::box_collection,
        reason = "keep the optional index one pointer wide"
    )]
    wildcards: Option<Box<HashMap<String, WildcardHosts>>>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServerNameSpec {
    host: String,
    pattern: String,
    #[serde(default)]
    insensitive: bool,
}

pub(crate) struct ServerName {
    host: Box<str>,
    pattern: pcre::Pattern,
}

impl ServerName {
    pub(crate) fn compile(specs: &[ServerNameSpec], routes: &[Route]) -> Result<Vec<Self>> {
        ensure!(specs.len() <= 16, "too many regex server names");
        let mut known = std::collections::HashSet::new();
        specs
            .iter()
            .map(|entry| {
                ensure!(
                    routes
                        .iter()
                        .any(|route| route.host == entry.host && !route.host.contains('*')),
                    "regex server name requires a declared exact route host"
                );
                ensure!(
                    known.insert((&entry.pattern, entry.insensitive)),
                    "duplicate regex server name"
                );
                Ok(Self {
                    host: entry.host.as_str().into(),
                    pattern: pcre::Pattern::compile(&entry.pattern, entry.insensitive)
                        .map_err(anyhow::Error::msg)?,
                })
            })
            .collect()
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        self.pattern.names()
    }
}

#[derive(Default)]
struct WildcardHosts {
    suffixes: HashMap<String, Host>,
    prefixes: HashMap<String, Host>,
}

#[derive(Default)]
struct Host {
    prefixes: Node,
    #[expect(
        clippy::box_collection,
        reason = "avoid an inline map in every prefix-only host"
    )]
    exact: Option<Box<HashMap<String, usize>>>,
    #[expect(
        clippy::box_collection,
        reason = "avoid a vector in every literal-only host"
    )]
    regexes: Option<Box<Vec<(LocationRegex, usize)>>>,
}

enum LocationRegex {
    Rust(Regex),
    Pcre(pcre::Pattern),
}

pub(crate) struct Selection<'a> {
    pub route: &'a Route,
    pub captures: Option<pcre::Captures>,
}

pub(crate) struct Wildcard<'a> {
    domain: &'a str,
    port: &'a str,
    suffix: bool,
}

fn authority_parts(authority: &str) -> (&str, &str) {
    authority
        .rfind(':')
        .map_or((authority, ""), |index| authority.split_at(index))
}

pub(crate) fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub(crate) fn wildcard(authority: &str) -> Option<Wildcard<'_>> {
    let (name, port) = authority_parts(authority);
    let (domain, suffix) = if let Some(suffix) = name.strip_prefix("*.") {
        (suffix, true)
    } else {
        (name.strip_suffix(".*")?, false)
    };
    if !dns_name(domain)
        || (!port.is_empty()
            && (port.len() > 6
                || !port[1..].bytes().all(|b| b.is_ascii_digit())
                || port[1..].parse::<u16>().ok().filter(|&p| p != 0).is_none()))
    {
        return None;
    }
    Some(Wildcard {
        domain,
        port,
        suffix,
    })
}

#[derive(Default)]
struct Node {
    route: Option<Prefix>,
    children: BTreeMap<u8, Edge>,
}

#[derive(Clone, Copy)]
struct Prefix {
    id: usize,
    mode: PrefixMode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrefixMode {
    Segment,
    Literal,
    SkipRegex,
}

struct Edge {
    prefix: Box<[u8]>,
    next: Node,
}

fn path_boundary(prefix: &[u8], suffix: &[u8]) -> bool {
    prefix.ends_with(b"/") || suffix.is_empty() || suffix.starts_with(b"/")
}

impl Routes {
    #[cfg(test)]
    pub fn compile(routes: &[Route]) -> Result<Self> {
        Self::compile_with_names(routes, Vec::new())
    }

    pub(crate) fn compile_with_names(
        routes: &[Route],
        regex_hosts: Vec<ServerName>,
    ) -> Result<Self> {
        let mut hosts = HashMap::<String, Host>::new();
        let mut wildcards = None;
        let mut named: Option<Box<HashMap<String, HashMap<String, usize>>>> = None;
        let parents = routes
            .iter()
            .any(|route| route.parent.is_some())
            .then(|| location_parents(routes))
            .transpose()?;
        let single = matches!(routes, [route]
            if regex_hosts.is_empty() && parents.is_none() && route.path_match == PathMatch::Prefix && !route.host.contains('*'));
        let mut nested = parents
            .as_ref()
            .map(|_| Box::<HashMap<usize, Host>>::default());
        let mut regex_by_host = HashMap::new();
        let mut regex_count = 0;
        if !single {
            for (id, route) in routes.iter().enumerate() {
                if route.path_match == PathMatch::Named {
                    named
                        .get_or_insert_with(Box::default)
                        .entry(route.host.clone())
                        .or_default()
                        .insert(
                            route.path_pattern.clone().expect("validated named route"),
                            id,
                        );
                    continue;
                }
                let index = if let Some(parent) = parents.as_ref().and_then(|parents| parents[id]) {
                    nested
                        .as_mut()
                        .expect("validated parent index")
                        .entry(parent)
                        .or_default()
                } else if let Some(pattern) = wildcard(&route.host) {
                    let by_port = wildcards.get_or_insert_with(|| Box::new(HashMap::new()));
                    let group: &mut WildcardHosts =
                        by_port.entry(pattern.port.to_owned()).or_default();
                    let names = if pattern.suffix {
                        &mut group.suffixes
                    } else {
                        &mut group.prefixes
                    };
                    names.entry(pattern.domain.to_owned()).or_default()
                } else {
                    hosts.entry(route.host.clone()).or_default()
                };
                match route.path_match {
                    PathMatch::Exact => {
                        index
                            .exact
                            .get_or_insert_with(|| Box::new(HashMap::new()))
                            .insert(route.path_prefix.clone(), id);
                    }
                    PathMatch::Regex | PathMatch::RegexInsensitive => {
                        let regexes = index.regexes.get_or_insert_with(Box::default);
                        let host_count = regex_by_host.entry(route.host.as_str()).or_insert(0);
                        ensure!(
                            *host_count < REGEXES_PER_HOST && regex_count < REGEXES_PER_CONFIG,
                            "regex route limit is {REGEXES_PER_HOST} per authority and {REGEXES_PER_CONFIG} per configuration"
                        );
                        let pattern = route
                            .path_pattern
                            .as_deref()
                            .expect("validated regex pattern");
                        let regex = if let Some(pcre) = &route.pcre {
                            LocationRegex::Pcre(pcre.clone())
                        } else {
                            LocationRegex::Rust(
                                RegexBuilder::new(pattern)
                                    .unicode(false)
                                    .case_insensitive(
                                        route.path_match == PathMatch::RegexInsensitive,
                                    )
                                    .nest_limit(32)
                                    .size_limit(128 * 1024)
                                    .dfa_size_limit(64 * 1024)
                                    .build()
                                    .map_err(|_| {
                                        anyhow::anyhow!(
                                            "invalid or oversized regex on route {}",
                                            route.id
                                        )
                                    })?,
                            )
                        };
                        regexes.push((regex, id));
                        *host_count += 1;
                        regex_count += 1;
                    }
                    mode => {
                        let mode = match mode {
                            PathMatch::Prefix => PrefixMode::Segment,
                            PathMatch::LiteralPrefix => PrefixMode::Literal,
                            PathMatch::PrefixNoRegex => PrefixMode::SkipRegex,
                            _ => unreachable!(),
                        };
                        index
                            .prefixes
                            .insert(route.path_prefix.as_bytes(), Prefix { id, mode });
                    }
                }
            }
        }
        let compiled = Self {
            single,
            named,
            hosts,
            regex_hosts: regex_hosts.into_boxed_slice(),
            wildcards,
            nested,
        };
        for route in routes {
            let action = route
                .action
                .as_deref()
                .and_then(crate::actions::Action::named);
            let pages = route
                .http_policy
                .error_pages
                .iter()
                .flat_map(crate::execution::ErrorPages::named);
            let terminal = route
                .content
                .as_deref()
                .and_then(crate::content::Handler::named_terminal);
            for name in action.into_iter().chain(pages).chain(terminal) {
                ensure!(
                    compiled.named(routes, &route.host, name).is_some(),
                    "unknown named location on route {}",
                    route.id
                );
            }
        }
        Ok(compiled)
    }

    pub fn named<'a>(&self, routes: &'a [Route], host: &str, name: &str) -> Option<&'a Route> {
        let index = self.named.as_ref()?.get(host)?.get(name)?;
        routes.get(*index)
    }

    #[cfg(test)]
    pub fn find<'a>(&self, routes: &'a [Route], host: &str, path: &str) -> Option<&'a Route> {
        self.select(routes, host, path, &mut pcre::Budget::default())
            .unwrap()
            .map(|found| found.route)
    }

    pub(crate) fn select<'a>(
        &self,
        routes: &'a [Route],
        host: &str,
        path: &str,
        budget: &mut pcre::Budget,
    ) -> Result<Option<Selection<'a>>, pcre::MatchError> {
        if self.single {
            let route = &routes[0];
            let prefix = route.path_prefix.as_bytes();
            return Ok((route.host == host
                && path
                    .as_bytes()
                    .strip_prefix(prefix)
                    .is_some_and(|rest| path_boundary(prefix, rest)))
            .then_some(Selection {
                route,
                captures: None,
            }));
        }

        let named_host = self.hosts.get(host).or_else(|| {
            let wildcards = self.wildcards.as_ref()?;
            let (name, port) = authority_parts(host);
            let group = wildcards.get(port)?;
            if !dns_name(name) {
                return None;
            }
            name.match_indices('.')
                .find_map(|(index, _)| group.suffixes.get(&name[index + 1..]))
                .or_else(|| {
                    name.rmatch_indices('.')
                        .find_map(|(index, _)| group.prefixes.get(&name[..index]))
                })
        });
        let mut server_capture = None;
        let host = if let Some(host) = named_host {
            host
        } else if !self.regex_hosts.is_empty() {
            let subject = authority_parts(host).0;
            let mut selected = None;
            for entry in &self.regex_hosts {
                if let Some(captures) = entry.pattern.matches(subject.as_bytes(), budget)? {
                    selected = self.hosts.get(entry.host.as_ref());
                    server_capture = Some(captures.bind(subject.as_bytes()));
                    break;
                }
            }
            let Some(host) = selected else {
                return Ok(None);
            };
            host
        } else {
            return Ok(None);
        };
        let found = host.lookup(path, self.nested.as_deref(), budget)?;
        Ok(match found {
            LocationMatch::None => None,
            LocationMatch::Prefix(id) => Some(Selection {
                route: &routes[id],
                captures: server_capture,
            }),
            LocationMatch::Final(id, captures) => Some(Selection {
                route: &routes[id],
                captures: captures.or(server_capture),
            }),
        })
    }
}

pub(crate) fn location_parents(routes: &[Route]) -> Result<Vec<Option<usize>>> {
    let ids: HashMap<_, _> = routes
        .iter()
        .enumerate()
        .map(|(i, route)| (route.id.as_str(), i))
        .collect();
    let parents = routes
        .iter()
        .map(|route| {
            route
                .parent
                .as_deref()
                .map(|id| {
                    let Some(&pos) = ids.get(id) else {
                        anyhow::bail!("unknown parent location on route {}", route.id);
                    };
                    let parent = &routes[pos];
                    ensure!(
                        parent.host == route.host
                            && route.path_match != PathMatch::Named
                            && !matches!(parent.path_match, PathMatch::Named | PathMatch::Exact),
                        "invalid parent location or host on route {}",
                        route.id
                    );
                    if !route.path_prefix.is_empty() {
                        ensure!(
                            parent.path_pattern.is_none(),
                            "literal location below a regex parent is unsupported on route {}",
                            route.id
                        );
                        let prefix = parent.path_prefix.as_bytes();
                        ensure!(
                            route
                                .path_prefix
                                .as_bytes()
                                .strip_prefix(prefix)
                                .is_some_and(|suffix| parent.path_match != PathMatch::Prefix
                                    || path_boundary(prefix, suffix)),
                            "location is outside its parent on route {}",
                            route.id
                        );
                    }
                    Ok(pos)
                })
                .transpose()
        })
        .collect::<Result<Vec<_>>>()?;
    for (start, route) in routes.iter().enumerate() {
        let mut ancestor = parents[start];
        let mut depth = 0;
        while let Some(id) = ancestor {
            ensure!(
                id != start && depth < LOCATION_DEPTH,
                "cyclic or excessively nested location on route {}",
                route.id
            );
            depth += 1;
            ancestor = parents[id];
        }
    }
    Ok(parents)
}

enum LocationMatch {
    None,
    Prefix(usize),
    Final(usize, Option<pcre::Captures>),
}

impl Host {
    fn lookup(
        &self,
        path: &str,
        nested: Option<&HashMap<usize, Self>>,
        budget: &mut pcre::Budget,
    ) -> Result<LocationMatch, pcre::MatchError> {
        if let Some(&id) = self.exact.as_ref().and_then(|index| index.get(path)) {
            return Ok(LocationMatch::Final(id, None));
        }
        let matched = self.longest_prefix(path.as_bytes());
        let mut fallback = LocationMatch::None;
        if let Some(prefix) = matched {
            fallback = LocationMatch::Prefix(prefix.id);
            if let Some(children) = nested.and_then(|levels| levels.get(&prefix.id)) {
                match children.lookup(path, nested, budget)? {
                    LocationMatch::None => (),
                    result @ LocationMatch::Prefix(_) => fallback = result,
                    result @ LocationMatch::Final(..) => return Ok(result),
                }
            }
        }
        if !matched.is_some_and(|prefix| prefix.mode == PrefixMode::SkipRegex) {
            if let Some(regexes) = &self.regexes {
                for (regex, id) in regexes.iter() {
                    let captures = match regex {
                        LocationRegex::Rust(regex) if regex.is_match(path.as_bytes()) => None,
                        LocationRegex::Rust(_) => continue,
                        LocationRegex::Pcre(regex) => {
                            match regex.matches(path.as_bytes(), budget)? {
                                Some(captures) => Some(captures),
                                None => continue,
                            }
                        }
                    };
                    if let Some(children) = nested.and_then(|levels| levels.get(id)) {
                        match children.lookup(path, nested, budget)? {
                            LocationMatch::Final(selected, inner) => {
                                return Ok(LocationMatch::Final(selected, inner.or(captures)))
                            }
                            LocationMatch::Prefix(selected) => {
                                return Ok(LocationMatch::Final(selected, captures))
                            }
                            LocationMatch::None => {}
                        }
                    }
                    return Ok(LocationMatch::Final(*id, captures));
                }
            }
        }
        Ok(fallback)
    }

    fn longest_prefix(&self, path: &[u8]) -> Option<Prefix> {
        let mut node = &self.prefixes;
        let mut remaining = path;
        let mut matched = None;
        while let Some(first) = remaining.first() {
            let Some(edge) = node.children.get(first) else {
                break;
            };
            let Some(suffix) = remaining.strip_prefix(edge.prefix.as_ref()) else {
                break;
            };
            node = &edge.next;
            if let Some(prefix) = node.route {
                if prefix.mode != PrefixMode::Segment || path_boundary(&edge.prefix, suffix) {
                    matched = Some(prefix);
                }
            }
            remaining = suffix;
        }
        matched
    }
}

impl Node {
    fn insert(&mut self, path: &[u8], route: Prefix) {
        let Some(&first) = path.first() else {
            debug_assert!(self.route.is_none(), "validated route keys are unique");
            self.route = Some(route);
            return;
        };
        match self.children.entry(first) {
            Entry::Vacant(entry) => {
                entry.insert(Edge {
                    prefix: path.into(),
                    next: Node {
                        route: Some(route),
                        ..Node::default()
                    },
                });
            }
            Entry::Occupied(mut entry) => {
                let edge = entry.get_mut();
                let common = path
                    .iter()
                    .zip(edge.prefix.iter())
                    .take_while(|(left, right)| left == right)
                    .count();
                if common < edge.prefix.len() {
                    let previous = Edge {
                        prefix: edge.prefix[common..].into(),
                        next: std::mem::take(&mut edge.next),
                    };
                    edge.prefix = edge.prefix[..common].into();
                    edge.next.children.insert(previous.prefix[0], previous);
                }
                edge.next.insert(&path[common..], route);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Balance;

    fn route(host: &str, path: &str, id: usize) -> Route {
        Route {
            id: format!("r{id}"),
            host: host.into(),
            parent: None,
            internal: None,
            direct_http1: false,
            http_policy: Default::default(),
            upstream_policy: None,
            path_prefix: path.into(),
            path_match: PathMatch::Prefix,
            regex_engine: Default::default(),
            pcre: None,
            path_pattern: None,
            headers: None,
            action: None,
            content: None,
            compression: None,
            cache: None,
            application: None,
            memcached_key: None,
            memcached: None,
            connect_retry: None,
            allow_clients: None,
            rate_zone: None,
            balance: Balance::RoundRobin,
            upstreams: vec!["origin".into()],
        }
    }

    #[test]
    fn flat_locations_order_exact_longest_prefix_and_first_regex() {
        let host = "example.test";
        let mut routes = [
            route(host, "/", 0),
            route(host, "/img", 1),
            route(host, "/private", 2),
            route(host, "/private/preview", 3),
            route(host, "/img/icon.png", 4),
            route(host, "", 5),
            route(host, "", 6),
        ];
        routes[1].path_match = PathMatch::LiteralPrefix;
        routes[2].path_match = PathMatch::PrefixNoRegex;
        routes[3].path_match = PathMatch::LiteralPrefix;
        routes[4].path_match = PathMatch::Exact;
        routes[5].path_match = PathMatch::Regex;
        routes[5].path_pattern = Some(r"^/img/.*[.]png$".into());
        routes[6].path_match = PathMatch::RegexInsensitive;
        routes[6].path_pattern = Some("[.]png$".into());
        let compiled = Routes::compile(&routes).unwrap();
        for (path, id) in [
            ("/imgix", 1),
            ("/img/icon.png", 4),
            ("/img/file.png", 5),
            ("/img/file.PNG", 6),
            ("/private/a.png", 2),
            ("/private/preview/a.png", 6),
            ("/elsewhere", 0),
        ] {
            assert_eq!(
                compiled.find(&routes, host, path).unwrap().id,
                routes[id].id
            );
        }
    }

    #[test]
    fn regex_location_count_and_diagnostics_are_bounded() {
        let regex_route = |i| {
            let mut route = route("example.test", "", i);
            route.path_match = PathMatch::Regex;
            route.path_pattern = Some(format!("^/{i}$"));
            route
        };
        let mut routes: Vec<_> = (0..=REGEXES_PER_HOST).map(regex_route).collect();
        assert!(Routes::compile(&routes[..REGEXES_PER_HOST]).is_ok());
        assert!(Routes::compile(&routes).is_err());
        routes[0].path_pattern = Some("(private+(".into());
        let error = Routes::compile(&routes[..1]).err().unwrap().to_string();
        assert!(!error.contains("private"));
        assert!(error.contains(&routes[0].id));
    }

    fn linear<'a>(routes: &'a [Route], host: &str, path: &str) -> Option<&'a Route> {
        routes
            .iter()
            .filter(|r| {
                r.host == host
                    && path.starts_with(&r.path_prefix)
                    && (r.path_prefix.ends_with('/')
                        || path.len() == r.path_prefix.len()
                        || path.as_bytes().get(r.path_prefix.len()) == Some(&b'/'))
            })
            .max_by_key(|r| r.path_prefix.len())
    }

    #[test]
    fn preserves_linear_match_semantics() {
        let prefixes = [
            "/api/v1/", "/", "/a", "/api", "/api/", "/apple", "/api/v12", "/á", "/â",
        ];
        let paths = [
            "/",
            "/a",
            "/a/b",
            "/ab",
            "/api",
            "/api/",
            "/api/v1",
            "/api/v1/",
            "/api/v1/items",
            "/api/v12",
            "/api/v12x",
            "/apples",
            "/unknown",
            "/á",
            "/â/o",
            "/ã",
            "*",
        ];
        for shift in 0..prefixes.len() {
            let mut routes: Vec<_> = prefixes
                .iter()
                .cycle()
                .skip(shift)
                .take(prefixes.len())
                .enumerate()
                .map(|(id, path)| route("a.test", path, id))
                .collect();
            routes.push(route("a.test:8080", "/api/", routes.len()));
            for routes in [&routes[..], &routes[..1], &routes[..0]] {
                let index = Routes::compile(routes).unwrap();
                for host in ["a.test", "a.test:8080", "other.test"] {
                    for path in paths {
                        assert_eq!(
                            index.find(routes, host, path).map(|r| r.id.as_str()),
                            linear(routes, host, path).map(|r| r.id.as_str()),
                            "{host} {path}",
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn wildcard_hosts_use_nginx_name_precedence_before_path_lookup() {
        let routes = [
            route("*.test", "/", 0),
            route("*.example.test", "/", 1),
            route("a.deep.*", "/", 2),
            route("a.*", "/", 3),
            route("a.example.test", "/exact", 4),
            route("*.example.test:8080", "/", 5),
            route("*.example.test", "/api", 6),
        ];
        let compiled = Routes::compile(&routes).unwrap();
        let resolve = |host, path| compiled.find(&routes, host, path).map(|r| r.id.as_str());
        assert_eq!(resolve("a.example.test", "/exact"), Some("r4"));
        assert_eq!(resolve("a.example.test", "/api"), None);
        assert_eq!(resolve("a.deep.example.test", "/"), Some("r1"));
        assert_eq!(resolve("a.deep.example.test", "/api/item"), Some("r6"));
        assert_eq!(resolve("a.deep.example.test", "/apix"), Some("r1"));
        assert_eq!(resolve("a.deep.invalid", "/"), Some("r2"));
        assert_eq!(resolve("a.invalid", "/"), Some("r3"));
        assert_eq!(resolve("example.test", "/"), Some("r0"));
        assert_eq!(resolve("test", "/"), None);
        assert_eq!(resolve("a.example.test:8080", "/"), Some("r5"));
        for host in [
            "a.example.test:8081",
            "a.example.test:",
            ".example.test",
            "a..example.test",
        ] {
            assert_eq!(resolve(host, "/"), None, "{host}");
        }
        let single = &routes[1..2];
        assert!(Routes::compile(single)
            .unwrap()
            .find(single, "a.example.test", "/")
            .is_some());
        assert!(Routes::compile(single)
            .unwrap()
            .find(single, "example.test", "/")
            .is_none());
    }

    #[test]
    fn wildcard_config_accepts_a_complete_edge_label_only() {
        for valid in [
            "*.example.org",
            "mail.*",
            "*.example.org:443",
            "a.b.*:65535",
        ] {
            assert!(wildcard(valid).is_some(), "{valid}");
        }
        for invalid in [
            "*",
            "*org",
            "www.*.org",
            "*.org.*",
            "*.Example.org",
            "*..org",
            "*.-org",
            "*.org:",
            "*.org:0",
            "*.org:65536",
            "*.org:+2",
            "*.org@edge",
        ] {
            assert!(wildcard(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn exact_location_precedes_prefix_only_for_the_identical_path() {
        let mut routes = [
            route("*.example.test", "/api", 0),
            route("*.example.test", "/api", 1),
        ];
        routes[1].path_match = PathMatch::Exact;
        let resolve = |routes: &[Route], path| {
            Routes::compile(routes)
                .unwrap()
                .find(routes, "x.example.test", path)
                .map(|r| r.id.clone())
        };
        assert_eq!(resolve(&routes, "/api"), Some("r1".into()));
        assert_eq!(resolve(&routes, "/api/"), Some("r0".into()));
        assert_eq!(resolve(&routes, "/api/child"), Some("r0".into()));
        assert_eq!(resolve(&routes, "/apix"), None);
        assert_eq!(resolve(&routes[1..], "/api/child"), None);
        routes[1].host = "x.example.test".into();
        assert_eq!(resolve(&routes, "/api/child"), None);
        assert_eq!(resolve(&routes[1..], "/api"), Some("r1".into()));
    }

    #[test]
    #[ignore = "release-mode route lookup measurement"]
    fn lookup_benchmark() {
        use std::{hint::black_box, time::Instant};
        const LOOKUPS: usize = 262_144;
        println!("layout,routes,repeat,matcher,lookups,elapsed_ns");
        for layout in ["shared-host", "distinct-hosts"] {
            for size in [1, 16, 128, 1024] {
                let routes: Vec<_> = (0..size)
                    .map(|id| {
                        let host = if layout == "shared-host" {
                            "a.test".to_owned()
                        } else {
                            format!("a{id}.test")
                        };
                        route(&host, &format!("/api/{id:04}/"), id)
                    })
                    .collect();
                let index = Routes::compile(&routes).unwrap();
                let queries: Vec<_> = routes
                    .iter()
                    .map(|r| (r.host.as_str(), format!("{}resource", r.path_prefix)))
                    .collect();
                let measure = |matcher: &str| {
                    let start = Instant::now();
                    for i in 0..LOOKUPS {
                        let (host, path) = &queries[i.wrapping_mul(239) % size];
                        let (host, path) = (black_box(*host), black_box(path.as_str()));
                        let found = if matcher == "radix" {
                            index.find(&routes, host, path)
                        } else {
                            linear(&routes, host, path)
                        };
                        black_box(found);
                    }
                    start.elapsed().as_nanos()
                };
                measure("linear");
                measure("radix");
                for repeat in 1..=7 {
                    let order = if repeat % 2 == 0 {
                        ["linear", "radix"]
                    } else {
                        ["radix", "linear"]
                    };
                    for matcher in order {
                        println!(
                            "{layout},{size},{repeat},{matcher},{LOOKUPS},{}",
                            measure(matcher)
                        );
                    }
                }
            }
        }
    }
}
