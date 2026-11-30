use super::{
    config::{access_allowed, UdpOptions, MAX_DATAGRAM_BYTES, UDP_QUEUE},
    ms, rate_delay, reserve_limits, Counters, Group, Limit, Selection, Session, SessionLog,
    SessionLogger, TransferCounts,
};
use crate::{
    admission::{PeerGate, PeerSlot},
    listeners::{Command, Key, Policies},
};
use anyhow::{Context, Result};
use bytes::Bytes;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{atomic::Ordering, Arc},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{sleep_until, Instant},
};

pub(crate) struct Policy {
    group: Arc<Group>,
    options: UdpOptions,
    limits: Vec<Limit>,
}

impl Policy {
    pub(super) fn new(group: Arc<Group>, options: UdpOptions, limits: Vec<Limit>) -> Self {
        Self {
            group,
            options,
            limits,
        }
    }
}

struct Association {
    pending: mpsc::Sender<Bytes>,
    max_datagram_bytes: usize,
}

pub(crate) async fn serve(
    key: Key,
    socket: Arc<UdpSocket>,
    policies: Policies,
    mut shutdown: watch::Receiver<Command>,
    counters: Arc<Counters>,
    buffers: Arc<Semaphore>,
    logger: Arc<SessionLogger>,
) -> Result<()> {
    // The same socket receives for both the published and admitted policies.
    let mut buffer = vec![0; MAX_DATAGRAM_BYTES + 1];
    let peers = Arc::new(PeerGate::new(usize::MAX));
    let mut sessions = HashMap::<SocketAddr, Association>::new();
    let mut tasks = JoinSet::new();
    let mut draining = false;
    loop {
        if draining && sessions.is_empty() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() == Command::Shutdown {
                    break;
                }
                draining = true;
            },
            ended = tasks.join_next(), if !tasks.is_empty() => {
                sessions.remove(&ended.expect("active UDP session")?);
            }
            packet = socket.recv_from(&mut buffer) => {
                let (size, client) = match packet {
                    Ok(packet) => packet,
                    Err(err) if matches!(err.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted) => continue,
                    Err(err) if err.raw_os_error() == Some(libc::EMSGSIZE) => {
                        dropped(&counters);
                        continue;
                    }
                    Err(err) => return Err(err).context("stream UDP receive"),
                };
                if client.port() == 0 || client.ip().is_unspecified() || client.ip().is_multicast() {
                    dropped(&counters);
                    continue;
                }
                if let Some(session) = sessions.get(&client) {
                    if size > session.max_datagram_bytes {
                        dropped(&counters);
                    } else if let Ok(permit) = session.pending.try_reserve() {
                        permit.send(Bytes::copy_from_slice(&buffer[..size]));
                    } else {
                        dropped(&counters);
                    }
                    continue;
                }
                let policy = match policies.borrow().get(&key) {
                    Some(crate::listeners::Policy::Udp(policy)) if !draining => policy.clone(),
                    _ => {
                        dropped(&counters);
                        continue;
                    }
                };
                let options = &policy.options;
                if size > options.max_datagram_bytes {
                    dropped(&counters);
                    continue;
                }
                let admitted = (sessions.len() < options.max_sessions && access_allowed(&options.access, client.ip()))
                    .then(|| peers.enter_with_limit(client.ip(), options.max_sessions_per_ip))
                    .flatten()
                    .and_then(|peer| {
                        let memory = buffers.clone().try_acquire_many_owned(options.buffer_charge()).ok()?;
                        let limits = reserve_limits(&policy.limits, client.ip())?;
                        let member = policy.group.select(client.ip(), &[])?;
                        Some((member, (peer, memory, limits)))
                    });
                let Some((member, admission)) = admitted else {
                    counters.rejected.fetch_add(1, Ordering::Relaxed);
                    dropped(&counters);
                    continue;
                };
                let (sender, receiver) = mpsc::channel(UDP_QUEUE);
                sender.try_send(Bytes::copy_from_slice(&buffer[..size])).expect("empty UDP session queue");
                sessions.insert(client, Association { pending: sender, max_datagram_bytes: options.max_datagram_bytes });
                let logger = (options.session_log == Some(true)).then(|| logger.clone());
                let relay = Relay { socket: socket.clone(), policy, logger, _admission: admission };
                let accounting = Session::new(counters.clone());
                tasks.spawn(relay.run(client, member, receiver, accounting));
            }
        }
    }
    // Closing all producers prevents new requests. Sessions may finish sending replies
    // for their queued requests until idle, their deadline, or the parent drain deadline.
    drop(sessions);
    while let Some(result) = tasks.join_next().await {
        result?;
    }
    Ok(())
}

fn dropped(counters: &Counters) {
    counters.datagrams_dropped.fetch_add(1, Ordering::Relaxed);
}

struct Relay {
    socket: Arc<UdpSocket>,
    policy: Arc<Policy>,
    logger: Option<Arc<SessionLogger>>,
    _admission: (PeerSlot, OwnedSemaphorePermit, Vec<PeerSlot>),
}

impl Relay {
    async fn run(
        self,
        client: SocketAddr,
        selection: Selection,
        mut pending: mpsc::Receiver<Bytes>,
        accounting: Session,
    ) -> SocketAddr {
        let counters = &accounting.0;
        let member = selection.index;
        let started = Instant::now();
        let deadline = started + ms(self.policy.options.session_timeout);
        let mut log = if self.logger.is_some() {
            self.socket
                .local_addr()
                .ok()
                .map(|listen| SessionLog::new(client, listen, started))
        } else {
            None
        };
        let result = async {
            let (address, dns) =
                tokio::time::timeout_at(deadline, self.policy.group.address(member)).await??;
            let address = address.expect("validated UDP destination");
            let local: SocketAddr = if let Some(local) = self.policy.options.source_bind {
                if local.is_ipv4() != address.is_ipv4() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "UDP source bind and upstream address families differ",
                    ));
                }
                local
            } else if address.is_ipv4() {
                (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
            } else {
                (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let upstream = UdpSocket::bind(local).await?;
            upstream.connect(address).await?;
            if !crate::dns::Address::current(&dns) {
                return Err(io::Error::other("retired Stream DNS address"));
            }
            self.forward(
                &upstream,
                client,
                &mut pending,
                deadline,
                counters,
                log.as_mut().map(|log| &mut log.counts),
            )
            .await
        }
        .await;
        if let Err(error) = result {
            if let Some(log) = log.as_mut() {
                log.outcome = "failed";
            }
            // Local socket exhaustion cannot prove that an upstream is unhealthy.
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::NetworkUnreachable
            ) {
                self.policy
                    .group
                    .fail(member, self.policy.options.failure_cooldown, counters);
            }
            dropped(counters);
        }
        if let (Some(logger), Some(log)) = (self.logger.as_ref(), log) {
            logger.emit("udp", log, counters);
        }
        client
    }

    async fn forward(
        &self,
        upstream: &UdpSocket,
        client: SocketAddr,
        pending: &mut mpsc::Receiver<Bytes>,
        deadline: Instant,
        counters: &Counters,
        mut counts: Option<&mut TransferCounts>,
    ) -> io::Result<()> {
        let mut buffer = vec![0; self.policy.options.max_datagram_bytes + 1];
        let mut credits = Credits::new(&self.policy.options);
        let mut input_closed = false;
        let options = &self.policy.options;
        let idle = ms(options.idle_timeout);
        let mut next_upload = None;
        let mut next_download = None;
        let timer = sleep_until(deadline.min(Instant::now() + idle));
        tokio::pin!(timer);
        loop {
            if timer.is_elapsed() || (input_closed && credits.packets == 0) {
                break;
            }
            tokio::select! {
                _ = &mut timer => break,
                packet = async {
                    wait_for_rate(next_upload).await;
                    pending.recv().await
                }, if !input_closed => {
                    let Some(packet) = packet else {
                        input_closed = true;
                        continue;
                    };
                    let send = tokio::select! {
                        _ = &mut timer => break,
                        result = upstream.send(&packet) => result,
                    };
                    match send {
                        Ok(n) if n == packet.len() => {
                            if let Some(counts) = counts.as_mut() {
                                counts.uploaded += n as u64;
                            }
                            credits.request(n);
                            let now = Instant::now();
                            if options.upload_rate != 0 {
                                next_upload = Some(now + rate_delay(n.max(1), options.upload_rate));
                            }
                            timer.as_mut().reset(deadline.min(now + idle));
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => dropped(counters),
                        Err(err) => return Err(err),
                        Ok(_) => dropped(counters),
                    }
                }
                result = async {
                    wait_for_rate(next_download).await;
                    upstream.recv(&mut buffer).await
                } => {
                    let size = match result {
                        Ok(size) => size,
                        Err(err) if err.raw_os_error() == Some(libc::EMSGSIZE) => {
                            dropped(counters);
                            continue;
                        }
                        Err(err) => return Err(err),
                    };
                    if size <= self.policy.options.max_datagram_bytes && credits.response(size) {
                        let sent = tokio::select! {
                            _ = &mut timer => break,
                            result = self.socket.send_to(&buffer[..size], client) => result,
                        };
                        match sent {
                            Ok(n) => {
                                if let Some(counts) = counts.as_mut() {
                                    counts.downloaded += n as u64;
                                }
                                if options.download_rate != 0 {
                                    next_download = Some(Instant::now() + rate_delay(size.max(1), options.download_rate));
                                }
                            }
                            Err(_) => dropped(counters),
                        }
                    } else {
                        dropped(counters);
                    }
                }
            }
        }
        Ok(())
    }
}

async fn wait_for_rate(next: Option<Instant>) {
    if let Some(next) = next.filter(|next| *next > Instant::now()) {
        sleep_until(next).await;
    }
}

// Charge a byte even for empty packets, and never bank more than a bounded
// burst. Both byte and packet limits apply across an entire session.
struct Credits {
    packets: usize,
    bytes: usize,
    ratio: usize,
    max_bytes: usize,
}

impl Credits {
    fn new(options: &UdpOptions) -> Self {
        let ratio = usize::from(options.max_response_ratio);
        Self {
            packets: 0,
            bytes: 0,
            ratio,
            max_bytes: 64 * options.max_datagram_bytes * ratio,
        }
    }

    fn request(&mut self, size: usize) {
        self.packets = (self.packets + 1).min(64);
        self.bytes = (self.bytes + size.max(1) * self.ratio).min(self.max_bytes);
    }

    fn response(&mut self, size: usize) -> bool {
        let bytes = size.max(1);
        if self.packets == 0 || self.bytes < bytes {
            return false;
        }
        self.packets -= 1;
        self.bytes -= bytes;
        if self.packets == 0 {
            self.bytes = 0;
        }
        true
    }
}
