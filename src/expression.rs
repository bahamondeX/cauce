//! Bounded, phase-checked expressions compiled before publishing a generation.
use crate::pcre;
use anyhow::{anyhow, ensure, Result};
use bytes::Bytes;
use hyper::{Method, StatusCode, Uri};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Write,
    net::SocketAddr,
    ops::Range,
    sync::Arc,
};

const STREAM_ADDRESS_VARIABLES: [&str; 8] = [
    "remote_addr",
    "remote_port",
    "realip_remote_addr",
    "realip_remote_port",
    "server_addr",
    "server_port",
    "proxy_protocol_addr",
    "proxy_protocol_port",
];

const STREAM_ADDRESS_COUNT: u16 = STREAM_ADDRESS_VARIABLES.len() as u16;

pub(crate) struct StreamExpression {
    expression: Expression,
    maps: Arc<StreamMaps>,
}

pub(crate) struct StreamMaps {
    names: BTreeMap<String, VariableId>,
    definitions: Vec<(Map, bool)>,
}

impl StreamMaps {
    pub(crate) fn build(specs: &BTreeMap<String, MapSpec>) -> Result<Arc<Self>> {
        ensure!(specs.len() <= 128, "too many Stream maps");
        let mut names = BTreeMap::new();
        let mut definitions = Vec::with_capacity(specs.len());
        for (index, name) in specs.keys().enumerate() {
            ensure!(
                !name.is_empty()
                    && name.len() <= 64
                    && name.bytes().all(name_char)
                    && !name.as_bytes()[0].is_ascii_digit()
                    && !STREAM_ADDRESS_VARIABLES.contains(&name.as_str()),
                "invalid Stream map name"
            );
            let id = VariableId(STREAM_ADDRESS_COUNT + index as u16);
            names.insert(name.clone(), id);
        }
        let mut total = 0;
        for spec in specs.values() {
            let patterns = compile_map_regexes(spec, &mut total)?;
            let map = Map::compile(spec, |source| parse_stream(source, &names), patterns)?;
            definitions.push((map, spec.volatile));
        }
        let mut resolved = vec![None; definitions.len()];
        let mut visiting = vec![false; definitions.len()];
        for index in 0..definitions.len() {
            Self::dependencies(&definitions, index, 0, &mut visiting, &mut resolved)?;
        }
        for ((_, volatile), properties) in definitions.iter_mut().zip(resolved) {
            *volatile = properties.expect("validated Stream map").1;
        }
        Ok(Arc::new(Self { names, definitions }))
    }

    fn dependencies(
        definitions: &[(Map, bool)],
        index: usize,
        depth: usize,
        visiting: &mut [bool],
        resolved: &mut [Option<(usize, bool)>],
    ) -> Result<(usize, bool)> {
        ensure!(!visiting[index], "Stream map dependency cycle");
        ensure!(depth < MAX_DEPTH, "Stream map dependency depth exceeded");
        if let Some((height, volatile)) = resolved[index] {
            ensure!(
                depth + height < MAX_DEPTH,
                "Stream map dependency depth exceeded"
            );
            return Ok((height, volatile));
        }
        visiting[index] = true;
        let (map, volatile) = &definitions[index];
        let parents: BTreeSet<_> = map
            .expressions()
            .flat_map(Expression::variables)
            .filter_map(|id| id.0.checked_sub(STREAM_ADDRESS_COUNT).map(usize::from))
            .collect();
        let (mut height, mut volatile) = (0, *volatile);
        for parent in parents {
            let (parent_height, parent_volatile) =
                Self::dependencies(definitions, parent, depth + 1, visiting, resolved)?;
            height = height.max(parent_height + 1);
            volatile |= parent_volatile;
        }
        visiting[index] = false;
        resolved[index] = Some((height, volatile));
        Ok((height, volatile))
    }
}

fn parse_stream(source: &str, names: &BTreeMap<String, VariableId>) -> Result<Expression> {
    Program::parse_with(source, |name| {
        let id = STREAM_ADDRESS_VARIABLES
            .iter()
            .position(|variable| *variable == name)
            .map(|index| VariableId(index as u16))
            .or_else(|| names.get(name).copied())
            .ok_or_else(|| anyhow!("undefined Stream variable {name:?}"))?;
        Ok(Op::Variable(id))
    })
}

impl StreamExpression {
    pub(crate) fn compile(source: &str, maps: Arc<StreamMaps>) -> Result<Self> {
        Ok(Self {
            expression: parse_stream(source, &maps.names)?,
            maps,
        })
    }

    pub(crate) fn evaluate(
        &self,
        remote: SocketAddr,
        socket_peer: SocketAddr,
        local: SocketAddr,
        forwarded: Option<SocketAddr>,
    ) -> Result<Bytes> {
        let mut evaluation = StreamEvaluation {
            addresses: [Some(remote), Some(socket_peer), Some(local), forwarded],
            maps: &self.maps,
            memo: Vec::new(),
            budget: Budget::default(),
        };
        evaluation.render(&self.expression)
    }
}

struct StreamEvaluation<'a> {
    addresses: [Option<SocketAddr>; 4],
    maps: &'a StreamMaps,
    memo: Vec<(u16, Bytes)>,
    budget: Budget,
}

impl StreamEvaluation<'_> {
    fn render(&mut self, expression: &Expression) -> Result<Bytes> {
        let (source, ops) = match expression {
            Expression::Dynamic { source, ops } => (source, ops),
            Expression::Literal(bytes) => return Ok(bytes.clone()),
        };
        let mut output = Vec::new();
        for op in ops {
            self.budget.operations += 1;
            ensure!(
                self.budget.operations <= 512,
                "Stream expression work exceeds limit"
            );
            let before = output.len();
            match op {
                Op::Text(range) => output.extend_from_slice(&source.as_bytes()[range.clone()]),
                Op::Variable(VariableId(index)) if *index < STREAM_ADDRESS_COUNT => {
                    if let Some(address) = self.addresses[usize::from(*index / 2)] {
                        if index % 2 == 0 {
                            write!(output, "{}", address.ip())?;
                        } else {
                            write!(output, "{}", address.port())?;
                        }
                    }
                }
                Op::Variable(VariableId(index)) => {
                    output.extend_from_slice(&self.map_value(*index)?);
                }
                _ => unreachable!("validated Stream expression"),
            }
            self.budget.bytes += output.len() - before;
            ensure!(
                output.len() <= MAX_OUTPUT && self.budget.bytes <= 65_536,
                "Stream expression output exceeds limit"
            );
        }
        Ok(output.into())
    }

    fn map_value(&mut self, index: u16) -> Result<Bytes> {
        if let Some((_, value)) = self.memo.iter().find(|(id, _)| *id == index) {
            return Ok(value.clone());
        }
        let (map, volatile) = &self.maps.definitions[usize::from(index - STREAM_ADDRESS_COUNT)];
        let source = self.render(&map.source)?;
        let key = std::str::from_utf8(&source)?;
        let result = if let Some(exact) = map.select(key) {
            exact
        } else {
            let key = if map.hostnames {
                source.strip_suffix(b".").unwrap_or(&source)
            } else {
                &source
            };
            let mut matched = &map.default;
            for (regex, output) in &map.regexes {
                if regex
                    .matches(key, &mut self.budget.regex)
                    .map_err(|_| anyhow!("Stream regex match limit"))?
                    .is_some()
                {
                    matched = output;
                    break;
                }
            }
            matched
        };
        let value = self.render(result)?;
        if !volatile {
            self.memo.push((index, value.clone()));
        }
        Ok(value)
    }
}

const MAX_OPERATIONS: usize = 64;
const MAX_OUTPUT: usize = 16_384;
const MAX_DEPTH: usize = 12;
const BUILTIN_COUNT: u16 = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VariableId(u16);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Phase {
    #[default]
    Connection,
    Request,
    PostAccess,
    Upstream,
    Response,
}

const BUILTINS: [(&str, Phase); BUILTIN_COUNT as usize] = [
    ("scheme", Phase::Connection),
    ("socket_peer", Phase::Connection),
    ("host", Phase::Request),
    ("uri", Phase::Request),
    ("request_method", Phase::Request),
    ("args", Phase::Request),
    ("remote_addr", Phase::Request),
    ("request_id", Phase::Request),
    ("request_uri", Phase::Request),
    ("authority", Phase::Request),
    ("server_name", Phase::Request),
];
const UPSTREAM_ADDR: VariableId = VariableId(BUILTIN_COUNT);
const STATUS: VariableId = VariableId(BUILTIN_COUNT + 1);
const UPSTREAM_STATUS: VariableId = VariableId(BUILTIN_COUNT + 2);
const USER_START: u16 = BUILTIN_COUNT + 3;

fn builtin(name: &str) -> Option<(VariableId, Phase)> {
    match name {
        "upstream_addr" => Some((UPSTREAM_ADDR, Phase::Upstream)),
        "status" => Some((STATUS, Phase::Response)),
        "upstream_status" => Some((UPSTREAM_STATUS, Phase::Response)),
        name => BUILTINS
            .iter()
            .position(|(candidate, _)| *candidate == name)
            .map(|index| (VariableId(index as u16), BUILTINS[index].1)),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Expression {
    Literal(Bytes),
    Dynamic { source: Box<str>, ops: Box<[Op]> },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Op {
    Text(Range<usize>),
    Variable(VariableId),
    Capture(Box<str>),
    ChildHeader(hyper::header::HeaderName, bool),
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct MapSpec {
    source: String,
    #[serde(default)]
    hostnames: bool,
    #[serde(default)]
    volatile: bool,
    #[serde(default)]
    default: String,
    entries: Vec<MapEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct MapEntry {
    key: String,
    #[serde(default, rename = "match")]
    kind: MapMatch,
    value: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum MapMatch {
    #[default]
    Exact,
    Regex,
    RegexInsensitive,
}

#[derive(Clone, Debug, PartialEq)]
struct Map {
    source: Expression,
    hostnames: bool,
    exact: HashMap<String, Expression>,
    suffix: HashMap<String, Expression>,
    prefix: HashMap<String, Expression>,
    regexes: Vec<(pcre::Pattern, Expression)>,
    default: Expression,
}

#[derive(Clone, Debug, PartialEq)]
enum Definition {
    Expression(Expression),
    Authorization,
    Map(Box<Map>),
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Properties {
    phase: Phase,
    volatile: bool,
    depth: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Program {
    names: BTreeMap<String, VariableId>,
    capture_names: BTreeSet<String>,
    definitions: Vec<Definition>,
    properties: Vec<Properties>,
}

fn name_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

impl Program {
    pub(crate) fn build(
        variables: &BTreeMap<String, String>,
        maps: &BTreeMap<String, MapSpec>,
        capture_names: impl IntoIterator<Item = String>,
        auth_names: BTreeSet<String>,
    ) -> Result<Self> {
        ensure!(
            variables.len() + maps.len() + auth_names.len() <= 128,
            "too many expression variables"
        );
        let mut program = Self {
            capture_names: capture_names.into_iter().collect(),
            ..Self::default()
        };
        let mut regexes = Vec::with_capacity(maps.len());
        let mut total = 0;
        for spec in maps.values() {
            let patterns = compile_map_regexes(spec, &mut total)?;
            for regex in patterns.values() {
                program
                    .capture_names
                    .extend(regex.names().map(str::to_owned));
            }
            regexes.push(patterns);
        }
        ensure!(
            program
                .capture_names
                .iter()
                .all(|name| builtin(name).is_none()),
            "capture name shadows a built-in variable"
        );
        for name in variables.keys().chain(auth_names.iter()).chain(maps.keys()) {
            ensure!(
                !name.is_empty()
                    && name.len() <= 64
                    && name.bytes().all(name_char)
                    && !name.as_bytes()[0].is_ascii_digit()
                    && builtin(name).is_none()
                    && !program.capture_names.contains(name),
                "invalid user variable name"
            );
            let id = VariableId(USER_START + program.names.len() as u16);
            ensure!(
                program.names.insert(name.clone(), id).is_none(),
                "duplicate user variable"
            );
        }
        for source in variables.values() {
            program
                .definitions
                .push(Definition::Expression(program.parse(source)?));
        }
        program
            .definitions
            .extend(auth_names.iter().map(|_| Definition::Authorization));
        for (spec, patterns) in maps.values().zip(regexes) {
            program
                .definitions
                .push(Definition::Map(Box::new(Map::compile(
                    spec,
                    |source| program.parse(source),
                    patterns,
                )?)));
        }
        let mut resolved = vec![None; program.definitions.len()];
        let mut active = vec![false; resolved.len()];
        let volatile: Vec<_> = maps.values().map(|m| m.volatile).collect();
        for index in 0..resolved.len() {
            program.properties_for(index, &mut resolved, &mut active, &volatile, 0)?;
        }
        program.properties = resolved
            .into_iter()
            .map(|p| p.expect("resolved variable"))
            .collect();
        Ok(program)
    }

    pub(crate) fn authorization_id(&self, name: &str) -> VariableId {
        self.names[name]
    }

    fn parse(&self, source: &str) -> Result<Expression> {
        Self::parse_with(source, |name| {
            if self.capture_names.contains(name) || matches!(name.as_bytes(), [b'1'..=b'9']) {
                return Ok(Op::Capture(name.into()));
            }
            let id = builtin(name)
                .map(|(id, _)| id)
                .or_else(|| self.names.get(name).copied())
                .ok_or_else(|| anyhow!("undefined expression variable"))?;
            Ok(Op::Variable(id))
        })
    }

    fn parse_with(source: &str, resolve: impl Fn(&str) -> Result<Op>) -> Result<Expression> {
        ensure!(source.len() <= 4096, "expression exceeds 4096 source bytes");
        if !source.contains('$') {
            return Ok(Expression::Literal(Bytes::copy_from_slice(
                source.as_bytes(),
            )));
        }
        let mut ops = Vec::new();
        let mut position = 0;
        while position < source.len() {
            let rest = &source[position..];
            if let Some(tail) = rest.strip_prefix('$') {
                position += 1;
                if tail.starts_with('$') {
                    ops.push(Op::Text(position..position + 1));
                    position += 1;
                } else {
                    let (name, consumed) = if let Some(braced) = tail.strip_prefix('{') {
                        let end = braced
                            .find('}')
                            .ok_or_else(|| anyhow!("unclosed variable expression"))?;
                        (&braced[..end], end + 2)
                    } else {
                        let end = tail.bytes().take_while(|byte| name_char(*byte)).count();
                        (&tail[..end], end)
                    };
                    ensure!(
                        !name.is_empty() && name.bytes().all(name_char),
                        "invalid expression variable"
                    );
                    ops.push(resolve(name)?);
                    position += consumed;
                }
            } else {
                let end = position + rest.find('$').unwrap_or(rest.len());
                ops.push(Op::Text(position..end));
                position = end;
            }
            ensure!(
                ops.len() <= MAX_OPERATIONS,
                "expression exceeds 64 operations"
            );
        }
        if ops.iter().all(|op| matches!(op, Op::Text(_))) {
            let literal: Vec<_> = ops
                .iter()
                .filter_map(|op| match op {
                    Op::Text(range) => Some(&source.as_bytes()[range.clone()]),
                    Op::Variable(_) | Op::Capture(_) | Op::ChildHeader(..) => None,
                })
                .flatten()
                .copied()
                .collect();
            return Ok(Expression::Literal(literal.into()));
        }
        Ok(Expression::Dynamic {
            source: source.into(),
            ops: ops.into_boxed_slice(),
        })
    }

    pub(crate) fn compile(&self, source: &str, phase: Phase) -> Result<Expression> {
        let expression = self.parse(source)?;
        ensure!(
            !expression.reads_captures() || phase >= Phase::Request,
            "expression capture is outside the request phase"
        );
        for id in expression.variables() {
            let required = builtin_phase(id)
                .unwrap_or_else(|| self.properties[usize::from(id.0 - USER_START)].phase);
            ensure!(
                required <= phase,
                "expression reads a variable outside its available phase"
            );
        }
        Ok(expression)
    }

    fn properties_for(
        &self,
        index: usize,
        resolved: &mut [Option<Properties>],
        active: &mut [bool],
        volatility: &[bool],
        depth: usize,
    ) -> Result<Properties> {
        ensure!(!active[index], "expression variable dependency cycle");
        ensure!(depth < MAX_DEPTH, "expression dependency depth exceeded");
        if let Some(value) = resolved[index] {
            ensure!(
                depth + value.depth < MAX_DEPTH,
                "expression dependency depth exceeded"
            );
            return Ok(value);
        }
        active[index] = true;
        let definition = &self.definitions[index];
        let mut value = Properties {
            phase: if matches!(definition, Definition::Authorization) {
                Phase::PostAccess
            } else {
                Phase::Connection
            },
            volatile: index
                .checked_sub(self.definitions.len() - volatility.len())
                .is_some_and(|map| volatility[map]),
            depth: 0,
        };
        for expression in definition.expressions() {
            if expression.reads_captures() {
                value.phase = value.phase.max(Phase::Request);
                value.volatile = true;
            }
            for id in expression.variables() {
                if let Some(phase) = builtin_phase(id) {
                    value.phase = value.phase.max(phase);
                } else {
                    let parent = self.properties_for(
                        usize::from(id.0 - USER_START),
                        resolved,
                        active,
                        volatility,
                        depth + 1,
                    )?;
                    value.phase = value.phase.max(parent.phase);
                    value.volatile |= parent.volatile;
                    value.depth = value.depth.max(parent.depth + 1);
                }
            }
        }
        active[index] = false;
        resolved[index] = Some(value);
        Ok(value)
    }
}

fn builtin_phase(id: VariableId) -> Option<Phase> {
    match id {
        UPSTREAM_ADDR => Some(Phase::Upstream),
        STATUS | UPSTREAM_STATUS => Some(Phase::Response),
        VariableId(id) => BUILTINS.get(usize::from(id)).map(|(_, phase)| *phase),
    }
}

impl Definition {
    fn expressions(&self) -> Box<dyn Iterator<Item = &Expression> + '_> {
        match self {
            Self::Expression(expression) => Box::new(std::iter::once(expression)),
            Self::Authorization => Box::new(std::iter::empty()),
            Self::Map(map) => Box::new(map.expressions()),
        }
    }
}

fn compile_map_regexes(spec: &MapSpec, total: &mut usize) -> Result<HashMap<usize, pcre::Pattern>> {
    let mut patterns = HashMap::new();
    for (index, entry) in spec
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.kind != MapMatch::Exact)
    {
        *total += 1;
        ensure!(
            *total <= 128 && patterns.len() < 16,
            "map regex configuration limit exceeded"
        );
        let regex = pcre::Pattern::compile(&entry.key, entry.kind == MapMatch::RegexInsensitive)
            .map_err(anyhow::Error::msg)?;
        patterns.insert(index, regex);
    }
    Ok(patterns)
}

impl Map {
    fn expressions(&self) -> impl Iterator<Item = &Expression> {
        std::iter::once(&self.source)
            .chain(std::iter::once(&self.default))
            .chain(self.exact.values())
            .chain(self.suffix.values())
            .chain(self.prefix.values())
            .chain(self.regexes.iter().map(|(_, expression)| expression))
    }

    fn compile(
        spec: &MapSpec,
        parse: impl Fn(&str) -> Result<Expression>,
        mut regexes: HashMap<usize, pcre::Pattern>,
    ) -> Result<Self> {
        ensure!(spec.entries.len() <= 1024, "too many map entries");
        let mut map = Self {
            source: parse(&spec.source)?,
            hostnames: spec.hostnames,
            default: parse(&spec.default)?,
            regexes: Vec::new(),
            exact: HashMap::new(),
            suffix: HashMap::new(),
            prefix: HashMap::new(),
        };
        for (index, entry) in spec.entries.iter().enumerate() {
            if let Some(pattern) = regexes.remove(&index) {
                map.regexes.push((pattern, parse(&entry.value)?));
                continue;
            }
            let key = &entry.key;
            ensure!(key.len() <= 1024 && key.is_ascii(), "invalid map key");
            let key = key.to_ascii_lowercase();
            let value = parse(&entry.value)?;
            if spec.hostnames {
                if let Some(suffix) = key.strip_prefix('.') {
                    ensure!(crate::routing::dns_name(suffix), "invalid hostname map key");
                    ensure!(
                        map.exact.insert(suffix.into(), value.clone()).is_none()
                            && map.suffix.insert(suffix.into(), value).is_none(),
                        "duplicate map key"
                    );
                    continue;
                }
                if let Some(suffix) = key.strip_prefix("*.") {
                    ensure!(crate::routing::dns_name(suffix), "invalid hostname map key");
                    ensure!(
                        map.suffix.insert(suffix.into(), value).is_none(),
                        "duplicate map key"
                    );
                    continue;
                }
                if let Some(prefix) = key.strip_suffix(".*") {
                    ensure!(crate::routing::dns_name(prefix), "invalid hostname map key");
                    ensure!(
                        map.prefix.insert(prefix.into(), value).is_none(),
                        "duplicate map key"
                    );
                    continue;
                }
            }
            ensure!(map.exact.insert(key, value).is_none(), "duplicate map key");
        }
        Ok(map)
    }

    fn select(&self, input: &str) -> Option<&Expression> {
        let input = if self.hostnames {
            input.strip_suffix('.').unwrap_or(input)
        } else {
            input
        };
        let key = if input.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(input.to_ascii_lowercase())
        } else {
            Cow::Borrowed(input)
        };
        self.exact.get(key.as_ref()).or_else(|| {
            if !self.hostnames || !crate::routing::dns_name(&key) {
                return None;
            }
            key.match_indices('.')
                .find_map(|(i, _)| self.suffix.get(&key[i + 1..]))
                .or_else(|| {
                    key.rmatch_indices('.')
                        .find_map(|(i, _)| self.prefix.get(&key[..i]))
                })
        })
    }
}

pub(crate) struct RequestValues<'a> {
    pub current: &'a Uri,
    pub original: &'a Uri,
    pub method: &'a Method,
    pub authority: &'a str,
    pub server_name: &'a str,
    pub secure: bool,
    pub client: crate::identity::Peer,
    pub socket_peer: crate::identity::Peer,
    pub request_id: &'a str,
    pub captures: Option<&'a pcre::Captures>,
}

#[derive(Default)]
pub(crate) struct Budget {
    operations: usize,
    bytes: usize,
    pub(crate) regex: pcre::Budget,
}

pub(crate) struct Evaluation<'a> {
    values: RequestValues<'a>,
    program: &'a Program,
    budget: &'a mut Budget,
    upstream: Option<&'a str>,
    status: Option<StatusCode>,
    upstream_status: Option<StatusCode>,
    memo: Vec<(VariableId, Bytes)>,
    host: Option<String>,
    peer: Option<String>,
    client: Option<String>,
    map_captures: Option<(Bytes, pcre::Captures)>,
    authorization: &'a [(VariableId, Bytes)],
}

impl<'a> Evaluation<'a> {
    pub(crate) fn new(
        values: RequestValues<'a>,
        program: &'a Program,
        budget: &'a mut Budget,
    ) -> Self {
        Self {
            values,
            program,
            budget,
            upstream: None,
            status: None,
            upstream_status: None,
            memo: Vec::new(),
            host: None,
            peer: None,
            client: None,
            map_captures: None,
            authorization: &[],
        }
    }

    pub(crate) fn authorized(mut self, values: &'a [(VariableId, Bytes)]) -> Self {
        self.authorization = values;
        self
    }

    pub(crate) fn response(
        mut self,
        status: StatusCode,
        upstream: Option<(&'a str, StatusCode)>,
    ) -> Self {
        self.set_response(status, upstream);
        self
    }

    pub(crate) fn set_response(
        &mut self,
        status: StatusCode,
        upstream: Option<(&'a str, StatusCode)>,
    ) {
        self.status = Some(status);
        self.upstream = upstream.map(|(address, _)| address);
        self.upstream_status = upstream.map(|(_, status)| status);
        self.memo.retain(|(id, _)| {
            self.program.properties[usize::from(id.0 - USER_START)].phase <= Phase::Request
        });
        self.map_captures = None;
    }

    fn append(budget: &mut Budget, output: &mut Vec<u8>, value: &[u8]) -> Result<(), ()> {
        budget.bytes += value.len();
        if output.len() + value.len() > MAX_OUTPUT || budget.bytes > 65_536 {
            return Err(());
        }
        output.extend_from_slice(value);
        Ok(())
    }

    fn write(&mut self, id: VariableId, output: &mut Vec<u8>) -> Result<(), ()> {
        let values = &self.values;
        let fragment = match id.0 {
            0 => {
                if values.secure {
                    "https"
                } else {
                    "http"
                }
            }
            1 => self
                .peer
                .get_or_insert_with(|| values.socket_peer.to_string()),
            2 => {
                let authority = values.authority;
                let hostname = if authority.starts_with('[') {
                    authority
                        .find(']')
                        .map_or(authority, |end| &authority[..=end])
                } else {
                    authority
                        .split_once(':')
                        .map_or(authority, |(host, _)| host)
                };
                if hostname.bytes().any(|byte| byte.is_ascii_uppercase()) {
                    self.host
                        .get_or_insert_with(|| hostname.to_ascii_lowercase())
                } else {
                    hostname
                }
            }
            3 => values.current.path(),
            4 => values.method.as_str(),
            5 => values.current.query().unwrap_or_default(),
            6 => self.client.get_or_insert_with(|| values.client.to_string()),
            7 => values.request_id,
            8 => values
                .original
                .path_and_query()
                .map_or("", |target| target.as_str()),
            9 => values.authority,
            10 => values.server_name,
            _ if id == UPSTREAM_ADDR => self.upstream.unwrap_or_default(),
            _ if id == UPSTREAM_STATUS => {
                self.upstream_status.as_ref().map_or("", StatusCode::as_str)
            }
            _ if id == STATUS => self.status.as_ref().ok_or(())?.as_str(),
            index => {
                if let Some((_, value)) = self.memo.iter().find(|(cached, _)| *cached == id) {
                    return Self::append(self.budget, output, value);
                }
                let index = usize::from(index - USER_START);
                let cacheable = !self.program.properties[index].volatile;
                let value = match &self.program.definitions[index] {
                    Definition::Expression(expression) => expression.evaluate(self)?,
                    Definition::Authorization => {
                        let bytes = self
                            .authorization
                            .iter()
                            .find(|(variable, _)| *variable == id)
                            .map_or(&[][..], |(_, value)| value.as_ref());
                        return Self::append(self.budget, output, bytes);
                    }
                    Definition::Map(map) => {
                        let source = map.source.evaluate(self)?;
                        let key = std::str::from_utf8(&source).map_err(|_| ())?;
                        if let Some(selected) = map.select(key) {
                            selected.evaluate(self)?
                        } else {
                            let bytes = if map.hostnames {
                                source.strip_suffix(b".").unwrap_or(&source)
                            } else {
                                &source
                            };
                            let mut selected = &map.default;
                            for (regex, output) in &map.regexes {
                                if let Some(captures) = regex
                                    .matches(bytes, &mut self.budget.regex)
                                    .map_err(|_| ())?
                                {
                                    self.map_captures = Some((source.clone(), captures));
                                    selected = output;
                                    break;
                                }
                            }
                            selected.evaluate(self)?
                        }
                    }
                };
                Self::append(self.budget, output, &value)?;
                if cacheable {
                    self.memo.push((id, value));
                }
                return Ok(());
            }
        };
        Self::append(self.budget, output, fragment.as_bytes())
    }
}

impl Expression {
    pub(crate) fn compile_child(source: &str) -> Result<Self> {
        Program::parse_with(source, |name| {
            if let Some((id, _)) = builtin(name)
                .filter(|(id, _)| matches!(*id, STATUS | UPSTREAM_STATUS | UPSTREAM_ADDR))
            {
                return Ok(Op::Variable(id));
            }
            let (field, upstream) = name
                .strip_prefix("upstream_http_")
                .map(|name| (name, true))
                .or_else(|| name.strip_prefix("sent_http_").map(|name| (name, false)))
                .ok_or_else(|| anyhow!("undefined authorization result variable"))?;
            let field = field.replace('_', "-");
            Ok(Op::ChildHeader(
                crate::authentication::extractable_header(&field)?,
                upstream,
            ))
        })
    }

    pub(crate) fn needs_child_upstream(&self) -> bool {
        matches!(self, Self::Dynamic { ops, .. } if ops.iter().any(|op| matches!(
            op, Op::ChildHeader(_, true) | Op::Variable(UPSTREAM_STATUS | UPSTREAM_ADDR)
        )))
    }

    pub(crate) fn evaluate_child(
        &self,
        child: &crate::subrequest::Observed,
        budget: &mut Budget,
    ) -> Result<Bytes, ()> {
        let Self::Dynamic { source, ops } = self else {
            return Ok(self.literal().expect("literal").clone());
        };
        let mut output = Vec::new();
        for op in ops {
            budget.operations += 1;
            if budget.operations > 512 {
                return Err(());
            }
            let field = match op {
                Op::Text(span) => &source.as_bytes()[span.clone()],
                Op::ChildHeader(name, upstream) => {
                    let headers = if *upstream {
                        child.upstream.as_ref().map(|origin| &origin.headers)
                    } else {
                        Some(&child.headers)
                    };
                    headers
                        .map(|headers| crate::authentication::assignment_header(headers, name))
                        .transpose()?
                        .unwrap_or_default()
                }
                Op::Variable(STATUS) => child.status.as_str().as_bytes(),
                Op::Variable(UPSTREAM_STATUS) => child
                    .upstream
                    .as_ref()
                    .map_or(&[][..], |origin| origin.status.as_str().as_bytes()),
                Op::Variable(UPSTREAM_ADDR) => child
                    .upstream
                    .as_ref()
                    .map_or(&[][..], |origin| origin.address.as_bytes()),
                _ => unreachable!("compiled child observation"),
            };
            Evaluation::append(budget, &mut output, field)?;
        }
        Ok(output.into())
    }

    fn variables(&self) -> impl Iterator<Item = VariableId> + '_ {
        let ops: &[Op] = match self {
            Self::Literal(_) => &[],
            Self::Dynamic { ops, .. } => ops,
        };
        ops.iter().filter_map(|op| match op {
            Op::Variable(id) => Some(*id),
            Op::Text(_) | Op::Capture(_) | Op::ChildHeader(..) => None,
        })
    }

    fn reads_captures(&self) -> bool {
        matches!(self, Self::Dynamic { ops, .. } if ops.iter().any(|op| matches!(op, Op::Capture(_))))
    }

    pub(crate) fn literal(&self) -> Option<&Bytes> {
        match self {
            Self::Literal(bytes) => Some(bytes),
            Self::Dynamic { .. } => None,
        }
    }

    pub(crate) fn evaluate(&self, context: &mut Evaluation<'_>) -> Result<Bytes, ()> {
        let Self::Dynamic { source, ops } = self else {
            return Ok(self.literal().expect("literal").clone());
        };
        let mut output = Vec::new();
        for operation in ops {
            context.budget.operations += 1;
            if context.budget.operations > 512 {
                return Err(());
            }
            match operation {
                Op::Text(span) => Evaluation::append(
                    context.budget,
                    &mut output,
                    &source.as_bytes()[span.clone()],
                )?,
                Op::Variable(id) => context.write(*id, &mut output)?,
                Op::ChildHeader(..) => return Err(()),
                Op::Capture(key) => {
                    let capture = match &context.map_captures {
                        Some((subject, captures)) => captures.get(subject, key),
                        None => context.values.captures.and_then(|captures| {
                            captures.get(context.values.current.path().as_bytes(), key)
                        }),
                    };
                    Evaluation::append(context.budget, &mut output, capture.unwrap_or_default())?;
                }
            }
        }
        Ok(output.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn volatile_stream_map_chain_obeys_shared_work_budget() {
        let specs = (0..11)
            .map(|index| {
                let source = if index == 0 {
                    "$remote_addr".to_owned()
                } else {
                    format!("${{m{}}}${{m{}}}", index - 1, index - 1)
                };
                (
                    format!("m{index}"),
                    MapSpec {
                        source,
                        hostnames: false,
                        volatile: index == 0,
                        default: String::new(),
                        entries: Vec::new(),
                    },
                )
            })
            .collect();
        let expression =
            StreamExpression::compile("$m10", StreamMaps::build(&specs).unwrap()).unwrap();
        let loopback = "127.0.0.1:1234".parse().unwrap();
        let error = expression
            .evaluate(loopback, loopback, loopback, None)
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("Stream expression work exceeds limit"));
    }

    fn values<'a>(current: &'a Uri, original: &'a Uri, authority: &'a str) -> RequestValues<'a> {
        RequestValues {
            current,
            original,
            authority,
            method: &Method::GET,
            server_name: "configured.test",
            secure: true,
            client: crate::identity::Peer::Ip("192.0.2.1".parse().unwrap()),
            socket_peer: crate::identity::Peer::Ip("127.0.0.1".parse().unwrap()),
            request_id: "r",
            captures: None,
        }
    }

    #[test]
    fn current_target_and_trusted_identity_are_independent() {
        let program = Program::default();
        let expression = program.compile("${scheme}|$request_uri|${uri}|$args|$request_method|$host|$authority|$server_name|$remote_addr|$socket_peer $$", Phase::Request).unwrap();
        let original = "/before?first=1".parse().unwrap();
        let current = "/after?last=2".parse().unwrap();
        let mut budget = Budget::default();
        let mut context = Evaluation::new(
            values(&current, &original, "EXAMPLE.TEST:443"),
            &program,
            &mut budget,
        );
        assert_eq!(expression.evaluate(&mut context).unwrap(),
            "https|/before?first=1|/after|last=2|GET|example.test|EXAMPLE.TEST:443|configured.test|192.0.2.1|127.0.0.1 $");
        assert_eq!(
            program
                .compile("price $$4", Phase::Connection)
                .unwrap()
                .literal()
                .unwrap(),
            "price $4"
        );
        for name in ["$unknown", "$status", "$upstream_addr", "${uri", "$"] {
            assert!(program.compile(name, Phase::Request).is_err());
        }
    }

    #[test]
    fn map_precedence_and_volatile_evaluation() {
        let spec = json!({"source":"$host","hostnames":true,"volatile":true,"default":"none",
            "entries":[{"key":"*.example.test","value":"wide"},
                {"key":"*.a.example.test","value":"suffix-$uri"},
                {"key":"www.*","value":"prefix"},
                {"key":"www.example.test","value":"exact"},
                {"key":".group.test","value":"shorthand"}]});
        let program = Program::build(
            &BTreeMap::from([("alias".into(), "$pick".into())]),
            &BTreeMap::from([("pick".into(), serde_json::from_value(spec).unwrap())]),
            [],
            BTreeSet::new(),
        )
        .unwrap();
        let expression = program.compile("$alias", Phase::Request).unwrap();
        let path = "/p".parse().unwrap();
        for (host, expected) in [
            ("WWW.example.test.", "exact"),
            ("www.a.example.test", "suffix-/p"),
            ("www.other.test", "prefix"),
            ("group.test", "shorthand"),
            ("node.group.test", "shorthand"),
            ("other.test", "none"),
        ] {
            let mut budget = Budget::default();
            let mut context = Evaluation::new(values(&path, &path, host), &program, &mut budget);
            assert_eq!(expression.evaluate(&mut context).unwrap(), expected);
            assert!(context.memo.is_empty());
        }
    }

    #[test]
    fn dependencies_and_shared_budget_are_bounded() {
        let variables = BTreeMap::from([
            ("alpha".into(), "$beta".into()),
            ("beta".into(), "$alpha".into()),
        ]);
        assert!(Program::build(&variables, &BTreeMap::new(), [], BTreeSet::new()).is_err());
        let variables = BTreeMap::from([("later".into(), "$upstream_addr".into())]);
        let program = Program::build(&variables, &BTreeMap::new(), [], BTreeSet::new()).unwrap();
        assert!(program.compile("$later", Phase::Request).is_err());
        assert!(program.compile("$later", Phase::Upstream).is_ok());
        assert!(program.compile(&"$uri".repeat(65), Phase::Request).is_err());

        let path: Uri = format!("/{}", "a".repeat(4095)).parse().unwrap();
        let program = Program::default();
        let expression = program.compile("$uri$uri$uri$uri", Phase::Request).unwrap();
        let mut budget = Budget::default();
        for _ in 0..4 {
            let mut context =
                Evaluation::new(values(&path, &path, "a.test"), &program, &mut budget);
            assert_eq!(expression.evaluate(&mut context).unwrap().len(), 16_384);
        }
        let mut context = Evaluation::new(values(&path, &path, "a.test"), &program, &mut budget);
        assert!(expression.evaluate(&mut context).is_err());
    }
}
