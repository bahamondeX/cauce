use anyhow::{ensure, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use crate::config::{identifier, milliseconds};

pub(crate) const BUFFER_BUDGET: u64 = 1 << 30;
pub(super) const MAX_DATAGRAM_BYTES: usize = 65_507;
pub(super) const MAX_CONNECT_ATTEMPTS: usize = 4;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct StreamConfig {
    pub upstreams: Vec<Upstream>,
    pub tcp: Vec<Tcp>,
    pub tls_passthrough: Vec<Passthrough>,
    pub udp: Vec<Udp>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub access: Vec<AccessRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limit_conn_zones: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limit_conn: Vec<ConnectionLimit>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub maps: BTreeMap<String, crate::expression::MapSpec>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub session_log: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectionLimit {
    pub zone: String,
    pub connections: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccessRule {
    allow: bool,
    source: AccessSource,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(try_from = "String", into = "String")]
enum AccessSource {
    All,
    Network(IpNet),
}

impl TryFrom<String> for AccessSource {
    type Error = &'static str;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        if value == "all" {
            return Ok(Self::All);
        }
        let network = value
            .parse::<IpAddr>()
            .map(IpNet::from)
            .or_else(|_| value.parse::<IpNet>())
            .map_err(|_| "Stream access source must be an IP address, CIDR or all")?;
        Ok(Self::Network(network.trunc()))
    }
}

impl From<AccessSource> for String {
    fn from(source: AccessSource) -> Self {
        match source {
            AccessSource::All => "all".into(),
            AccessSource::Network(network) => network.to_string(),
        }
    }
}

pub(super) fn access_allowed(rules: &[AccessRule], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    rules
        .iter()
        .find(|rule| match rule.source {
            AccessSource::All => true,
            AccessSource::Network(network) => network.contains(&ip),
        })
        .is_none_or(|rule| rule.allow)
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Balance {
    #[default]
    WeightedRoundRobin,
    ConsistentHash,
    LeastConnections,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Upstream {
    pub id: String,
    #[serde(default)]
    pub(super) balance: Balance,
    pub endpoints: Vec<Endpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_resilience: Option<crate::resilience::ConnectSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_health: Option<crate::resilience::ActiveSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<crate::config::UpstreamTls>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_alpn: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Endpoint {
    pub address: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_address: Option<String>,
    pub unix: Option<PathBuf>,
    #[serde(default = "weight")]
    pub weight: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backup: bool,
}

fn weight() -> u16 {
    1
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tcp {
    pub listen: SocketAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_expression: Option<String>,
    #[serde(default)]
    pub options: TcpOptions,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<crate::config::InboundTls>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_alpn: Vec<String>,
    #[serde(default = "tls_handshake_timeout", deserialize_with = "milliseconds")]
    pub tls_handshake_timeout: u64,
}

fn tls_handshake_timeout() -> u64 {
    5_000
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Passthrough {
    pub listen: SocketAddr,
    pub default_upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub non_tls_upstream: Option<String>,
    pub routes: Vec<TlsRoute>,
    #[serde(default)]
    pub options: TcpOptions,
    #[serde(default = "preread_bytes")]
    pub preread_bytes: usize,
    #[serde(default = "header_ms", deserialize_with = "milliseconds")]
    pub preread_timeout: u64,
}

fn preread_bytes() -> usize {
    32 * 1024
}

fn header_ms() -> u64 {
    2_000
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct TlsRoute {
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub upstream: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct TcpOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_log: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub access: Vec<AccessRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limit_conn: Vec<ConnectionLimit>,
    #[serde(deserialize_with = "milliseconds")]
    pub connect_timeout: u64,
    #[serde(
        deserialize_with = "milliseconds",
        skip_serializing_if = "zero_duration"
    )]
    pub retry_timeout: u64,
    pub connect_attempts: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_bind: Option<SocketAddr>,
    #[serde(skip_serializing_if = "rate_disabled")]
    pub upload_rate: u32,
    #[serde(skip_serializing_if = "rate_disabled")]
    pub download_rate: u32,
    #[serde(deserialize_with = "milliseconds")]
    pub idle_timeout: u64,
    #[serde(deserialize_with = "milliseconds")]
    pub session_timeout: u64,
    #[serde(deserialize_with = "milliseconds")]
    pub failure_cooldown: u64,
    pub max_sessions: usize,
    pub max_sessions_per_ip: Option<usize>,
    pub buffer_bytes: usize,
    pub receive_buffer_bytes: Option<usize>,
    pub send_buffer_bytes: Option<usize>,
    pub nodelay: bool,
    pub keepalive_secs: Option<u64>,
    pub reuse_port: bool,
    pub proxy_in: Option<ProxyIn>,
    pub proxy_out: Option<ProxyVersion>,
}

impl TcpOptions {
    pub(super) fn buffer_charge(&self, preread: usize) -> u32 {
        (2 * self.buffer_bytes + preread + self.proxy_in.as_ref().map_or(0, |p| p.max_header_bytes))
            as u32
    }
}

impl Default for TcpOptions {
    fn default() -> Self {
        Self {
            session_log: None,
            access: Vec::new(),
            limit_conn: Vec::new(),
            connect_timeout: 5_000,
            retry_timeout: 0,
            connect_attempts: 1,
            source_bind: None,
            upload_rate: 0,
            download_rate: 0,
            idle_timeout: 60_000,
            session_timeout: 3_600_000,
            failure_cooldown: 1_000,
            max_sessions: 1_024,
            max_sessions_per_ip: None,
            buffer_bytes: 8_192,
            receive_buffer_bytes: None,
            send_buffer_bytes: None,
            nodelay: true,
            keepalive_secs: None,
            reuse_port: false,
            proxy_in: None,
            proxy_out: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProxyIn {
    pub trusted_peers: crate::identity::Networks,
    #[serde(default = "header_ms", deserialize_with = "milliseconds")]
    pub header_timeout: u64,
    #[serde(default = "proxy_bytes")]
    pub max_header_bytes: usize,
}

fn proxy_bytes() -> usize {
    512
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProxyVersion {
    V1,
    V2,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct UdpOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_log: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub access: Vec<AccessRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limit_conn: Vec<ConnectionLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_bind: Option<SocketAddr>,
    #[serde(skip_serializing_if = "rate_disabled")]
    pub upload_rate: u32,
    #[serde(skip_serializing_if = "rate_disabled")]
    pub download_rate: u32,
    #[serde(deserialize_with = "milliseconds")]
    pub idle_timeout: u64,
    #[serde(deserialize_with = "milliseconds")]
    pub session_timeout: u64,
    #[serde(deserialize_with = "milliseconds")]
    pub failure_cooldown: u64,
    pub max_sessions: usize,
    pub max_sessions_per_ip: usize,
    pub max_datagram_bytes: usize,
    pub max_response_ratio: u16,
    pub reuse_port: bool,
}

impl UdpOptions {
    pub(super) fn buffer_charge(&self) -> u32 {
        ((UDP_QUEUE + 2) * (self.max_datagram_bytes + 1)) as u32
    }
}

impl Default for UdpOptions {
    fn default() -> Self {
        Self {
            session_log: None,
            access: Vec::new(),
            limit_conn: Vec::new(),
            source_bind: None,
            upload_rate: 0,
            download_rate: 0,
            idle_timeout: 10_000,
            session_timeout: 60_000,
            failure_cooldown: 1_000,
            max_sessions: 1_024,
            max_sessions_per_ip: 64,
            max_datagram_bytes: 1_232,
            max_response_ratio: 3,
            reuse_port: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Udp {
    pub listen: SocketAddr,
    pub upstream: String,
    #[serde(default)]
    pub options: UdpOptions,
}

pub(super) const UDP_QUEUE: usize = 4;

fn valid_duration(ms: u64) -> bool {
    (1..=86_400_000).contains(&ms)
}

fn rate_disabled(rate: &u32) -> bool {
    *rate == 0
}

fn zero_duration(value: &u64) -> bool {
    *value == 0
}

fn validate_alpn(protocols: &[String], tls: bool) -> Result<()> {
    let mut seen = HashSet::new();
    ensure!(
        protocols.is_empty()
            || (tls
                && protocols.len() <= 32
                && protocols.iter().all(|protocol| {
                    (1..=255).contains(&protocol.len()) && seen.insert(protocol)
                })),
        "Stream ALPN requires TLS and at most 32 unique protocol IDs of 1 to 255 bytes"
    );
    Ok(())
}

fn valid_source_bind(address: Option<SocketAddr>) -> bool {
    address.is_none_or(|addr| !addr.ip().is_multicast() && addr.ip().to_canonical() == addr.ip())
}

impl TcpOptions {
    fn validate(&self) -> Result<()> {
        ensure!(self.access.len() <= 256, "too many TCP access rules");
        ensure!(
            valid_source_bind(self.source_bind),
            "invalid TCP source bind address"
        );
        ensure!(
            [
                self.connect_timeout,
                self.idle_timeout,
                self.session_timeout,
                self.failure_cooldown
            ]
            .into_iter()
            .all(valid_duration),
            "invalid TCP timeout"
        );
        ensure!(
            (1..=MAX_CONNECT_ATTEMPTS).contains(&self.connect_attempts),
            "invalid TCP connect attempt limit"
        );
        ensure!(
            self.retry_timeout == 0 || valid_duration(self.retry_timeout),
            "invalid TCP retry timeout"
        );
        ensure!(
            (1..=100_000).contains(&self.max_sessions),
            "invalid TCP admission limit"
        );
        ensure!(
            self.max_sessions_per_ip
                .is_none_or(|n| (1..=self.max_sessions).contains(&n)),
            "invalid TCP peer admission limit"
        );
        ensure!(
            (512..=65_536).contains(&self.buffer_bytes),
            "invalid TCP copy buffer size"
        );
        ensure!(
            [self.receive_buffer_bytes, self.send_buffer_bytes]
                .into_iter()
                .flatten()
                .all(|n| (1024..=4_194_304).contains(&n)),
            "invalid TCP socket buffer size"
        );
        ensure!(
            self.keepalive_secs
                .is_none_or(|n| (1..=86_400).contains(&n)),
            "invalid TCP keepalive"
        );
        if let Some(header) = &self.proxy_in {
            ensure!(
                (16..=4096).contains(&header.max_header_bytes)
                    && valid_duration(header.header_timeout),
                "invalid PROXY input limit"
            );
        }
        Ok(())
    }
}

impl StreamConfig {
    pub(crate) fn has_session_logs(&self) -> bool {
        self.tcp
            .iter()
            .map(|entry| entry.options.session_log)
            .chain(
                self.tls_passthrough
                    .iter()
                    .map(|entry| entry.options.session_log),
            )
            .chain(self.udp.iter().map(|entry| entry.options.session_log))
            .any(|enabled| enabled.unwrap_or(self.session_log))
    }

    pub(crate) fn has_listeners(&self) -> bool {
        !self.tcp.is_empty() || !self.tls_passthrough.is_empty() || !self.udp.is_empty()
    }

    pub(crate) fn validate(&self, mut tcp_addrs: Vec<SocketAddr>, dns_enabled: bool) -> Result<()> {
        ensure!(self.access.len() <= 256, "too many Stream access rules");
        let mut zones = HashSet::new();
        ensure!(
            self.limit_conn_zones.len() <= 64
                && self
                    .limit_conn_zones
                    .iter()
                    .all(|zone| identifier(zone) && zones.insert(zone)),
            "invalid or duplicate Stream connection limit zone"
        );
        let validate_limits = |rules: &[ConnectionLimit]| -> Result<()> {
            let mut seen = HashSet::new();
            ensure!(
                rules.len() <= 8
                    && rules.iter().all(|rule| {
                        zones.contains(&rule.zone)
                            && (1..=65_535).contains(&rule.connections)
                            && seen.insert(&rule.zone)
                    }),
                "invalid or duplicate Stream connection limit"
            );
            Ok(())
        };
        validate_limits(&self.limit_conn)?;
        let count = self.tcp.len() + self.tls_passthrough.len() + self.udp.len();
        ensure!(
            count <= 64 && self.upstreams.len() <= 256,
            "too many stream listeners or upstreams"
        );
        let mut groups = std::collections::HashMap::new();
        for upstream in &self.upstreams {
            validate_alpn(&upstream.tls_alpn, upstream.tls.is_some())?;
            ensure!(
                identifier(&upstream.id) && (1..=64).contains(&upstream.endpoints.len()),
                "invalid stream upstream"
            );
            ensure!(
                groups.insert(upstream.id.as_str(), upstream).is_none(),
                "duplicate stream upstream"
            );
            if let Some(resilience) = &upstream.connect_resilience {
                resilience.validate()?;
            }
            if let Some(health) = &upstream.active_health {
                health.validate()?;
            }
            if let Some(tls) = &upstream.tls {
                crate::config::validate_tls_versions(tls.versions.as_deref())?;
                crate::tls::server_name(tls)?;
                ensure!(!tls.ca_file.is_empty(), "Stream TLS requires a trust store");
            }
            let mut seen = HashSet::new();
            ensure!(
                upstream.endpoints.iter().any(|endpoint| !endpoint.backup)
                    && (upstream.balance != Balance::ConsistentHash
                        || upstream.endpoints.iter().all(|endpoint| !endpoint.backup)),
                "Stream upstream requires a primary endpoint and hash does not support backups"
            );
            for endpoint in &upstream.endpoints {
                ensure!(
                    match (&endpoint.address, &endpoint.unix, &endpoint.dns_address) {
                        (Some(addr), None, None) =>
                            addr.port() != 0
                                && !addr.ip().is_unspecified()
                                && !addr.ip().is_multicast(),
                        (None, Some(path), None) =>
                            path.is_absolute()
                                && !path.as_os_str().as_encoded_bytes().contains(&0)
                                && path.as_os_str().len() <= 103,
                        (None, None, Some(destination)) =>
                            dns_enabled && crate::dns::valid_destination(destination),
                        _ => false,
                    } && (1..=100).contains(&endpoint.weight)
                        && seen.insert((&endpoint.address, &endpoint.unix, &endpoint.dns_address)),
                    "invalid or duplicate stream endpoint"
                );
            }
        }
        let mut udp_addrs = Vec::new();
        let validate_source = |id: &str, options: &TcpOptions| -> Result<()> {
            if options.source_bind.is_some() {
                ensure!(
                    groups[id]
                        .endpoints
                        .iter()
                        .all(|endpoint| endpoint.unix.is_none()),
                    "TCP source binding requires IP upstreams"
                );
            }
            Ok(())
        };
        let mut memory = 0u64;
        let mut tcp = |address, options: &TcpOptions, preread: usize| -> Result<()> {
            add_address(&mut tcp_addrs, address)?;
            options.validate()?;
            validate_limits(&options.limit_conn)?;
            memory += options.max_sessions as u64 * u64::from(options.buffer_charge(preread));
            Ok(())
        };
        for listener in &self.tcp {
            validate_alpn(&listener.tls_alpn, listener.tls.is_some())?;
            tcp(listener.listen, &listener.options, 0)?;
            if let Some(tls) = &listener.tls {
                tls.validate()?;
            }
            ensure!(
                valid_duration(listener.tls_handshake_timeout),
                "invalid Stream TLS handshake deadline"
            );
            match (
                &listener.upstream,
                &listener.return_text,
                &listener.return_expression,
            ) {
                (Some(upstream), None, None) => {
                    ensure!(
                        groups.contains_key(upstream.as_str()),
                        "unknown TCP upstream"
                    );
                    validate_source(upstream, &listener.options)?;
                }
                (None, Some(text), None) | (None, None, Some(text)) => ensure!(
                    text.len() <= 65_536
                        && listener.options.source_bind.is_none()
                        && listener.options.proxy_out.is_none(),
                    "Stream return requires bounded text and no upstream socket options"
                ),
                _ => anyhow::bail!(
                    "TCP requires exactly one upstream, return_text or return_expression"
                ),
            }
        }
        for listener in &self.tls_passthrough {
            ensure!(
                (512..=65_536).contains(&listener.preread_bytes)
                    && valid_duration(listener.preread_timeout),
                "invalid TLS preread limit"
            );
            // Include the saved wire bytes and the incremental parser's copy.
            tcp(
                listener.listen,
                &listener.options,
                2 * listener.preread_bytes,
            )?;
            ensure!(
                listener.routes.len() <= 128
                    && (!listener.routes.is_empty() || listener.default_upstream.is_some()),
                "invalid TLS preread route count"
            );
            let mut routes = HashSet::new();
            for default in [
                listener.default_upstream.as_ref(),
                listener.non_tls_upstream.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                ensure!(
                    groups
                        .get(default.as_str())
                        .is_some_and(|group| group.tls.is_none()),
                    "unknown default or non-TLS preread upstream"
                );
                validate_source(default, &listener.options)?;
            }
            for route in &listener.routes {
                let sni = route.sni.as_ref().map(|s| s.to_ascii_lowercase());
                ensure!(
                    sni.as_ref().is_none_or(|s| !s.ends_with('.')
                        && !s.contains('_')
                        && matches!(
                            rustls::pki_types::ServerName::try_from(s.as_str()),
                            Ok(rustls::pki_types::ServerName::DnsName(_))
                        ))
                        && route
                            .alpn
                            .as_ref()
                            .is_none_or(|p| !p.is_empty() && p.len() <= 255)
                        && (sni.is_some() || route.alpn.is_some())
                        && groups
                            .get(route.upstream.as_str())
                            .is_some_and(|group| group.tls.is_none())
                        && routes.insert((sni, &route.alpn)),
                    "invalid or duplicate TLS preread route"
                );
                validate_source(&route.upstream, &listener.options)?;
            }
        }
        for listener in &self.udp {
            add_address(&mut udp_addrs, listener.listen)?;
            let opts = &listener.options;
            ensure!(opts.access.len() <= 256, "too many UDP access rules");
            validate_limits(&opts.limit_conn)?;
            ensure!(
                valid_source_bind(opts.source_bind),
                "invalid UDP source bind address"
            );
            ensure!(
                (1..=100_000).contains(&opts.max_sessions)
                    && (1..=opts.max_sessions).contains(&opts.max_sessions_per_ip)
                    && (1..=MAX_DATAGRAM_BYTES).contains(&opts.max_datagram_bytes)
                    && (1..=3).contains(&opts.max_response_ratio)
                    && [
                        opts.idle_timeout,
                        opts.session_timeout,
                        opts.failure_cooldown
                    ]
                    .into_iter()
                    .all(valid_duration),
                "invalid UDP limits"
            );
            ensure!(
                groups
                    .get(listener.upstream.as_str())
                    .is_some_and(|group| group.tls.is_none()
                        && group.connect_resilience.is_none()
                        && group.active_health.is_none()
                        && group
                            .endpoints
                            .iter()
                            .all(|endpoint| endpoint.unix.is_none())),
                "UDP requires an IP upstream group without TCP connection resilience or active health"
            );
            memory += opts.max_sessions as u64 * u64::from(opts.buffer_charge());
        }
        ensure!(
            memory <= BUFFER_BUDGET,
            "aggregate stream buffer budget exceeds 1 GiB"
        );
        Ok(())
    }
}

pub(crate) fn add_address(used: &mut Vec<SocketAddr>, address: SocketAddr) -> Result<()> {
    ensure!(
        address.port() != 0 && address.ip().to_canonical() == address.ip(),
        "stream listeners require a fixed port and native IP family"
    );
    ensure!(
        !used.iter().any(|other| other.port() == address.port()
            && (other.ip() == address.ip()
                || (other.is_ipv4() == address.is_ipv4()
                    && (other.ip().is_unspecified() || address.ip().is_unspecified())))),
        "overlapping stream listeners"
    );
    used.push(address);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_admission_and_buffer_boundaries_are_enforced() {
        let mut options = TcpOptions::default();
        assert!(options.validate().is_ok());

        options.max_sessions_per_ip = Some(options.max_sessions + 1);
        assert!(options.validate().is_err());
        options = TcpOptions::default();

        options.buffer_bytes = 511;
        assert!(options.validate().is_err());
        options.buffer_bytes = 65_537;
        assert!(options.validate().is_err());
        options.buffer_bytes = 512;
        assert!(options.validate().is_ok());
        options.buffer_bytes = 65_536;
        assert!(options.validate().is_ok());
    }

    #[test]
    fn tcp_proxy_header_limits_are_enforced() {
        let mut options = TcpOptions {
            proxy_in: Some(ProxyIn {
                trusted_peers: crate::identity::Networks::try_from(vec!["127.0.0.1/32".to_owned()])
                    .unwrap(),
                header_timeout: 2_000,
                max_header_bytes: 15,
            }),
            ..TcpOptions::default()
        };
        assert!(options.validate().is_err());
        options.proxy_in.as_mut().unwrap().max_header_bytes = 16;
        assert!(options.validate().is_ok());
        options.proxy_in.as_mut().unwrap().max_header_bytes = 4096;
        assert!(options.validate().is_ok());
        options.proxy_in.as_mut().unwrap().max_header_bytes = 4097;
        assert!(options.validate().is_err());
    }

    #[test]
    fn listener_addresses_reject_overlaps_and_mapped_ipv4() {
        let mut used = Vec::new();
        add_address(&mut used, "127.0.0.1:12345".parse().unwrap()).unwrap();
        assert!(add_address(&mut used, "0.0.0.0:12345".parse().unwrap()).is_err());
        assert!(add_address(&mut used, "[::ffff:127.0.0.1]:12346".parse().unwrap()).is_err());
    }
}
