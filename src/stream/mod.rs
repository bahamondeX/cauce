//! Raw TCP and UDP listener lifecycle, independent of the HTTP service.
pub(crate) mod config;
mod proxy_encode;
mod proxy_protocol;
pub(crate) mod tcp;
pub(crate) mod udp;

use crate::{
    admission::{PeerGate, PeerSlot},
    listeners::{Key, Policy},
    resilience::{probe_result, ActiveHealth, ActiveProbe},
};
use anyhow::Result;
use config::{Balance, ConnectionLimit, Endpoint, StreamConfig, Upstream};
use rustls::pki_types::ServerName;
use socket2::{Domain, Socket, Type};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    time::Duration,
};
use tokio::time::Instant;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub(crate) type LimitZones = HashMap<String, Arc<PeerGate>>;

struct Limit {
    gate: Arc<PeerGate>,
    connections: usize,
}

fn compile_limits(
    local: &[ConnectionLimit],
    parent: &[ConnectionLimit],
    zones: &LimitZones,
) -> Vec<Limit> {
    let rules = if local.is_empty() { parent } else { local };
    rules
        .iter()
        .map(|rule| Limit {
            gate: zones[&rule.zone].clone(),
            connections: rule.connections,
        })
        .collect()
}

fn reserve_limits(limits: &[Limit], ip: IpAddr) -> Option<Vec<PeerSlot>> {
    limits
        .iter()
        .map(|rule| rule.gate.enter_with_limit(ip, rule.connections))
        .collect()
}

#[derive(Default)]
pub(crate) struct Counters {
    pub(crate) accepted: AtomicU64,
    pub(crate) active: AtomicU64,
    pub(crate) rejected: AtomicU64,
    pub(crate) upstream_failures: AtomicU64,
    pub(crate) datagrams_dropped: AtomicU64,
    pub(crate) log_dropped: AtomicU64,
}

struct Session(Arc<Counters>);

impl Session {
    fn new(counters: Arc<Counters>) -> Self {
        counters.accepted.fetch_add(1, Ordering::Relaxed);
        counters.active.fetch_add(1, Ordering::Relaxed);
        Self(counters)
    }
}

#[derive(Default)]
pub(crate) struct TransferCounts {
    uploaded: u64,
    downloaded: u64,
}

struct SessionLog {
    peer: SocketAddr,
    client: SocketAddr,
    listener: SocketAddr,
    started: Instant,
    counts: TransferCounts,
    outcome: &'static str,
}

impl SessionLog {
    fn new(peer: SocketAddr, listener: SocketAddr, started: Instant) -> Self {
        Self {
            peer,
            client: peer,
            listener,
            started,
            counts: TransferCounts::default(),
            outcome: "closed",
        }
    }

    fn write(&self, protocol: &'static str, duration_ms: u64) {
        use std::io::Write;
        let _ = writeln!(std::io::stderr().lock(),
            "{{\"event\":\"stream_session\",\"protocol\":\"{}\",\"listener\":\"{}\",\"socket_peer\":\"{}\",\"client\":\"{}\",\"upload_bytes\":{},\"download_bytes\":{},\"duration_ms\":{},\"outcome\":\"{}\"}}",
            protocol, self.listener, self.peer, self.client, self.counts.uploaded,
            self.counts.downloaded, duration_ms, self.outcome);
    }
}

type LogEvent = (&'static str, SessionLog, u64);

#[derive(Default)]
pub(crate) struct SessionLogger {
    sender: Mutex<Option<mpsc::SyncSender<LogEvent>>>,
}

impl SessionLogger {
    pub(crate) fn activate(&self) {
        let mut sender = self.sender.lock().unwrap();
        if sender.is_some() {
            return;
        }
        let (tx, rx) = mpsc::sync_channel::<LogEvent>(256);
        if std::thread::Builder::new()
            .name("stream-log".into())
            .spawn(move || {
                while let Ok((protocol, log, duration_ms)) = rx.recv() {
                    log.write(protocol, duration_ms);
                }
            })
            .is_ok()
        {
            *sender = Some(tx);
        }
    }

    fn emit(&self, protocol: &'static str, log: SessionLog, counters: &Counters) {
        let duration_ms = log.started.elapsed().as_millis() as u64;
        let sent = self
            .sender
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|sender| sender.try_send((protocol, log, duration_ms)).is_ok());
        if !sent {
            counters.log_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Member {
    dns_cursor: AtomicUsize,
    endpoint: Endpoint,
    seed: u64,
    failed_until: AtomicU64,
    circuit: Option<Arc<crate::resilience::Circuit>>,
    active_health: Option<Arc<ActiveHealth>>,
}

type ClientTls = (TlsConnector, ServerName<'static>);

#[derive(Clone, Default)]
struct MemberLoad {
    active: u64,
    current_weight: i64,
}

struct Selection {
    index: usize,
    tracked: Option<Arc<Group>>,
}

impl Drop for Selection {
    fn drop(&mut self) {
        if let Some(group) = &self.tracked {
            group.loads.lock().unwrap()[self.index].active -= 1;
        }
    }
}

struct Group {
    tls: Option<ClientTls>,
    resolver: Option<Arc<crate::dns::Resolver>>,
    members: Vec<Member>,
    tickets: [Vec<usize>; 2],
    cursors: [AtomicUsize; 2],
    started: Instant,
    balance: Balance,
    loads: Mutex<Vec<MemberLoad>>,
}

impl Group {
    fn compile(
        config: &Upstream,
        resolver: Option<Arc<crate::dns::Resolver>>,
        tls: Option<ClientTls>,
    ) -> Self {
        use std::os::unix::ffi::OsStrExt;
        let members = config
            .endpoints
            .iter()
            .map(|endpoint| {
                let seed = if let Some(address) = endpoint.address {
                    crate::balance::hash(address.to_string().as_bytes())
                } else if let Some(destination) = &endpoint.dns_address {
                    crate::balance::hash(destination.as_bytes())
                } else {
                    crate::balance::hash(endpoint.unix.as_ref().unwrap().as_os_str().as_bytes())
                };
                Member {
                    dns_cursor: AtomicUsize::new(0),
                    endpoint: endpoint.clone(),
                    seed,
                    failed_until: AtomicU64::new(0),
                    circuit: config
                        .connect_resilience
                        .as_ref()
                        .map(|policy| policy.compile(seed)),
                    active_health: config.active_health.as_ref().map(|_| Arc::default()),
                }
            })
            .collect();
        let tickets = [false, true].map(|backup| {
            let weights = config.endpoints.iter().map(|endpoint| {
                if endpoint.backup == backup {
                    u64::from(endpoint.weight)
                } else {
                    0
                }
            });
            if config.balance == Balance::WeightedRoundRobin {
                crate::balance::tickets(&weights.collect::<Vec<_>>())
            } else {
                Vec::new()
            }
        });
        Self {
            resolver,
            tls,
            members,
            tickets,
            cursors: [const { AtomicUsize::new(0) }; 2],
            started: Instant::now(),
            balance: config.balance,
            loads: Mutex::new(if config.balance == Balance::LeastConnections {
                vec![MemberLoad::default(); config.endpoints.len()]
            } else {
                Vec::new()
            }),
        }
    }

    async fn address(
        &self,
        index: usize,
    ) -> std::io::Result<(Option<SocketAddr>, Option<crate::dns::Address>)> {
        let member = &self.members[index];
        self.resolve_member(member, &member.dns_cursor).await
    }

    async fn resolve_member(
        &self,
        member: &Member,
        cursor: &AtomicUsize,
    ) -> std::io::Result<(Option<SocketAddr>, Option<crate::dns::Address>)> {
        if let Some(destination) = &member.endpoint.dns_address {
            let (address, token) = self
                .resolver
                .as_ref()
                .expect("validated Stream DNS")
                .choose(destination, cursor)
                .await
                .map_err(std::io::Error::other)?;
            return Ok((Some(address), Some(token)));
        }
        Ok((member.endpoint.address, None))
    }

    async fn probe(&self, index: usize) -> Result<()> {
        let member = &self.members[index];
        let health = member
            .active_health
            .as_ref()
            .expect("configured Stream probe");
        let (address, dns) = self.resolve_member(member, &health.dns_cursor).await?;
        if let Some(address) = address {
            tokio::net::TcpStream::connect(address).await?;
        } else {
            let path = member.endpoint.unix.as_ref().unwrap();
            tokio::net::UnixStream::connect(path).await?;
        }
        if !crate::dns::Address::current(&dns) {
            anyhow::bail!("retired Stream probe address");
        }
        Ok(())
    }

    fn select(self: &Arc<Self>, ip: IpAddr, tried: &[usize]) -> Option<Selection> {
        let now = self.started.elapsed().as_millis() as u64;
        let eligible = |i: usize| {
            let member = &self.members[i];
            !tried.contains(&i)
                && member
                    .active_health
                    .as_ref()
                    .is_none_or(|health| health.eligible())
                && member.failed_until.load(Ordering::Relaxed) <= now
                && member
                    .circuit
                    .as_ref()
                    .is_none_or(|circuit| circuit.eligible(std::time::Instant::now()))
        };
        let index = match self.balance {
            Balance::WeightedRoundRobin => {
                self.tickets.iter().enumerate().find_map(|(tier, tickets)| {
                    if tickets.is_empty() {
                        return None;
                    }
                    let start = self.cursors[tier].fetch_add(1, Ordering::Relaxed) % tickets.len();
                    let first = tickets[start];
                    if eligible(first) {
                        Some(first)
                    } else {
                        // Skip a failed member without repeatedly scanning its weight tickets.
                        (1..self.members.len())
                            .map(|i| (first + i) % self.members.len())
                            .find(|&i| {
                                self.members[i].endpoint.backup == (tier == 1) && eligible(i)
                            })
                    }
                })
            }
            Balance::ConsistentHash => {
                let key = crate::balance::key(ip);
                self.members
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| eligible(*i))
                    .map(|(i, member)| {
                        let n = ((crate::balance::mix(key ^ member.seed) >> 11) + 1) as f64;
                        let uniform = n / (1u64 << 53) as f64;
                        (
                            i,
                            -uniform.ln() / f64::from(member.endpoint.weight),
                            member.seed,
                        )
                    })
                    .min_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.2.cmp(&b.2)))
                    .map(|(i, _, _)| i)
            }
            Balance::LeastConnections => {
                let mut loads = self.loads.lock().unwrap();
                let eligible = self
                    .members
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| eligible(*i));
                let (best, member) = eligible.clone().min_by(|(a, left), (b, right)| {
                    left.endpoint
                        .backup
                        .cmp(&right.endpoint.backup)
                        .then_with(|| {
                            (loads[*a].active * u64::from(right.endpoint.weight))
                                .cmp(&(loads[*b].active * u64::from(left.endpoint.weight)))
                        })
                })?;
                let active = loads[best].active;
                let weight = u64::from(member.endpoint.weight);
                let mut winner = best;
                let mut total = 0;
                for (i, candidate) in eligible {
                    if candidate.endpoint.backup == member.endpoint.backup
                        && loads[i].active * weight == active * u64::from(candidate.endpoint.weight)
                    {
                        let weight = i64::from(candidate.endpoint.weight);
                        total += weight;
                        loads[i].current_weight += weight;
                        if loads[i].current_weight > loads[winner].current_weight {
                            winner = i;
                        }
                    }
                }
                loads[winner].current_weight -= total;
                loads[winner].active += 1;
                return Some(Selection {
                    index: winner,
                    tracked: Some(self.clone()),
                });
            }
        }?;
        Some(Selection {
            index,
            tracked: None,
        })
    }

    fn fail(&self, member: usize, cooldown_ms: u64, counters: &Counters) {
        let now = self.started.elapsed().as_millis() as u64;
        self.members[member]
            .failed_until
            .fetch_max(now + cooldown_ms, Ordering::Relaxed);
        counters.upstream_failures.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) fn socket(address: SocketAddr, kind: Type, reuse_port: bool) -> std::io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, None)?;
    socket.set_nonblocking(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    socket.bind(&address.into())?;
    Ok(socket)
}

#[derive(Default)]
pub(crate) struct TlsMaterial {
    upstream: HashMap<String, ClientTls>,
    downstream: HashMap<SocketAddr, TlsAcceptor>,
}

pub(crate) async fn prepare_tls(config: Option<&StreamConfig>) -> Result<TlsMaterial> {
    let Some(config) = config else {
        return Ok(TlsMaterial::default());
    };
    let upstreams: Vec<_> = config
        .upstreams
        .iter()
        .filter_map(|group| {
            group
                .tls
                .clone()
                .map(|tls| (group.id.clone(), tls, group.tls_alpn.clone()))
        })
        .collect();
    let listeners: Vec<_> = config
        .tcp
        .iter()
        .filter_map(|listener| {
            listener
                .tls
                .clone()
                .map(|tls| (listener.listen, tls, listener.tls_alpn.clone()))
        })
        .collect();
    tokio::task::spawn_blocking(move || {
        let mut material = TlsMaterial::default();
        for (id, tls, alpn) in upstreams {
            material.upstream.insert(
                id,
                (
                    TlsConnector::from(crate::tls::load_raw_client(&tls, &alpn)?),
                    crate::tls::server_name(&tls)?,
                ),
            );
        }
        for (listen, tls, alpn) in listeners {
            material.downstream.insert(
                listen,
                TlsAcceptor::from(crate::tls::load_raw_server(&tls, &alpn)?),
            );
        }
        Ok(material)
    })
    .await?
}

pub(crate) fn compile_listeners(
    config: &StreamConfig,
    resolver: Option<Arc<crate::dns::Resolver>>,
    mut tls: TlsMaterial,
    policies: &mut HashMap<Key, Policy>,
    probes: &mut Vec<ActiveProbe>,
    limit_zones: &LimitZones,
) -> Result<()> {
    let maps = crate::expression::StreamMaps::build(&config.maps)?;
    let mut tcp_groups = HashMap::new();
    let mut udp_groups = HashMap::new();
    // Health and selection state are specific to the transport.
    for group in &config.upstreams {
        let compiled = Arc::new(Group::compile(
            group,
            resolver.clone(),
            tls.upstream.remove(&group.id),
        ));
        if let Some(health) = &group.active_health {
            let used = config
                .tcp
                .iter()
                .any(|entry| entry.upstream.as_ref() == Some(&group.id))
                || config.tls_passthrough.iter().any(|entry| {
                    entry.default_upstream.as_ref() == Some(&group.id)
                        || entry.non_tls_upstream.as_ref() == Some(&group.id)
                        || entry.routes.iter().any(|route| route.upstream == group.id)
                });
            if used {
                for (index, member) in compiled.members.iter().enumerate() {
                    let target = compiled.clone();
                    probes.push(ActiveProbe::new(
                        health.clone(),
                        member.active_health.clone().unwrap(),
                        member.seed,
                        move || {
                            let target = target.clone();
                            async move { probe_result(target.probe(index).await) }
                        },
                    ));
                }
            }
        }
        tcp_groups.insert(group.id.as_str(), compiled);
    }
    for entry in &config.tcp {
        let mut options = entry.options.clone();
        options.session_log.get_or_insert(config.session_log);
        if options.access.is_empty() {
            options.access.clone_from(&config.access);
        }
        let response = if let Some(expression) = &entry.return_expression {
            Some(tcp::ReturnPayload::Expression(
                crate::expression::StreamExpression::compile(expression, maps.clone())?,
            ))
        } else {
            entry.return_text.clone().map(tcp::ReturnPayload::Text)
        };
        let policy = tcp::Listener::plain(
            entry
                .upstream
                .as_deref()
                .map(|upstream| tcp_groups[upstream].clone()),
            response,
            compile_limits(&options.limit_conn, &config.limit_conn, limit_zones),
            options,
            tls.downstream.remove(&entry.listen),
            ms(entry.tls_handshake_timeout),
        );
        policies.insert(Key::Tcp(entry.listen), Policy::Tcp(Arc::new(policy)));
    }
    for entry in &config.tls_passthrough {
        let mut entry = entry.clone();
        entry.options.session_log.get_or_insert(config.session_log);
        if entry.options.access.is_empty() {
            entry.options.access.clone_from(&config.access);
        }
        let key = Key::Tcp(entry.listen);
        let limits = compile_limits(&entry.options.limit_conn, &config.limit_conn, limit_zones);
        let policy = tcp::Listener::tls(entry, limits, &tcp_groups);
        policies.insert(key, Policy::Tcp(Arc::new(policy)));
    }
    for entry in &config.udp {
        let group = udp_groups
            .entry(entry.upstream.as_str())
            .or_insert_with(|| {
                Arc::new(Group::compile(
                    config
                        .upstreams
                        .iter()
                        .find(|group| group.id == entry.upstream)
                        .unwrap(),
                    resolver.clone(),
                    None,
                ))
            });
        let mut options = entry.options.clone();
        options.session_log.get_or_insert(config.session_log);
        if options.access.is_empty() {
            options.access.clone_from(&config.access);
        }
        let limits = compile_limits(&options.limit_conn, &config.limit_conn, limit_zones);
        let policy = udp::Policy::new(group.clone(), options, limits);
        policies.insert(Key::Udp(entry.listen), Policy::Udp(Arc::new(policy)));
    }
    Ok(())
}

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

fn rate_delay(bytes: usize, bytes_per_second: u32) -> Duration {
    Duration::from_nanos((bytes as u64 * 1_000_000_000).div_ceil(u64::from(bytes_per_second)))
}
