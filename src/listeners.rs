//! Admission and drain ownership for independently bound Stream and mail sockets.
use crate::{config::Config, dns, mail, resilience::ActiveProbe, stream, telemetry::Metrics};
use anyhow::{ensure, Result};
use socket2::Type;
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::SocketAddr,
    sync::Arc,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{watch, Semaphore},
    task::{AbortHandle, Id, JoinHandle, JoinSet},
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Key {
    Tcp(SocketAddr),
    Udp(SocketAddr),
}

impl Key {
    fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (Self::Tcp(candidate), Self::Tcp(active))
            | (Self::Udp(candidate), Self::Udp(active)) => {
                crate::stream::config::add_address(&mut vec![active], candidate).is_err()
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SocketOptions {
    StreamTcp(bool),
    StreamUdp(bool),
    Mail,
}

fn sockets(config: &Config) -> HashMap<Key, SocketOptions> {
    let mut descriptors = HashMap::new();
    if let Some(stream) = &config.stream {
        descriptors.extend(stream.tcp.iter().map(|spec| {
            (
                Key::Tcp(spec.listen),
                SocketOptions::StreamTcp(spec.options.reuse_port),
            )
        }));
        descriptors.extend(stream.tls_passthrough.iter().map(|spec| {
            (
                Key::Tcp(spec.listen),
                SocketOptions::StreamTcp(spec.options.reuse_port),
            )
        }));
        descriptors.extend(stream.udp.iter().map(|spec| {
            (
                Key::Udp(spec.listen),
                SocketOptions::StreamUdp(spec.options.reuse_port),
            )
        }));
    }
    descriptors.extend(
        config
            .mail
            .iter()
            .map(|spec| (Key::Tcp(spec.listen), SocketOptions::Mail)),
    );
    descriptors
}

pub(crate) enum Policy {
    Tcp(Arc<stream::tcp::Listener>),
    Udp(Arc<stream::udp::Policy>),
    Mail(Arc<mail::Listener>),
}

pub(crate) type Policies = watch::Receiver<HashMap<Key, Policy>>;

enum Socket {
    Tcp(TcpListener),
    Udp(Arc<UdpSocket>),
}

impl Socket {
    fn bind(key: Key, options: SocketOptions) -> Result<Self> {
        use anyhow::Context;
        match key {
            Key::Tcp(address) => {
                let reuse_port = matches!(options, SocketOptions::StreamTcp(true));
                let socket = stream::socket(address, Type::STREAM, reuse_port)
                    .with_context(|| format!("Stream or mail TCP bind {address}"))?;
                socket.listen(1024)?;
                Ok(Self::Tcp(TcpListener::from_std(socket.into())?))
            }
            Key::Udp(address) => {
                let reuse_port = matches!(options, SocketOptions::StreamUdp(true));
                let socket = stream::socket(address, Type::DGRAM, reuse_port)
                    .with_context(|| format!("Stream UDP bind {address}"))?;
                Ok(Self::Udp(Arc::new(UdpSocket::from_std(socket.into())?)))
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Command {
    Active,
    Retire,
    Shutdown,
}

pub(crate) struct Supervisor {
    policies: watch::Sender<HashMap<Key, Policy>>,
    stream_buffers: Arc<Semaphore>,
    stream_logger: Arc<stream::SessionLogger>,
    active: HashMap<Key, (watch::Sender<Command>, AbortHandle)>,
    draining: HashMap<Id, (Key, watch::Sender<Command>)>,
    probes: Option<JoinHandle<()>>,
    probe_limit: Arc<Semaphore>,
    limit_zones: stream::LimitZones,
}

impl Default for Supervisor {
    fn default() -> Self {
        Self {
            policies: watch::Sender::new(HashMap::new()),
            stream_buffers: Arc::new(Semaphore::new(stream::config::BUFFER_BUDGET as usize)),
            stream_logger: Arc::default(),
            active: HashMap::new(),
            draining: HashMap::new(),
            probes: None,
            probe_limit: Arc::new(Semaphore::new(16)),
            limit_zones: HashMap::new(),
        }
    }
}

impl Supervisor {
    pub(crate) fn limit_zones(&self) -> stream::LimitZones {
        self.limit_zones.clone()
    }

    fn stop_probes(&mut self) {
        if let Some(current) = self.probes.take() {
            current.abort();
        }
    }

    fn start<F, T>(&mut self, key: Key, tasks: &mut JoinSet<Result<()>>, serve: F)
    where
        F: FnOnce(watch::Receiver<Command>) -> T,
        T: Future<Output = Result<()>> + Send + 'static,
    {
        let (stop, signal) = watch::channel(Command::Active);
        let handler = tasks.spawn(serve(signal));
        let previous = self.active.insert(key, (stop, handler));
        debug_assert!(previous.is_none());
    }

    fn retire_removed(&mut self, desired: &HashSet<Key>) {
        self.active.retain(|key, (stop, task)| {
            if desired.contains(key) {
                return true;
            }
            stop.send_replace(Command::Retire);
            self.draining.insert(task.id(), (*key, stop.clone()));
            false
        });
    }

    pub(crate) fn draining_keys(&self) -> Vec<Key> {
        self.draining.values().map(|(key, _)| *key).collect()
    }

    pub(crate) fn drained(&mut self, id: Id) -> bool {
        self.draining.remove(&id).is_some()
    }

    pub(crate) fn shutdown(&mut self) {
        self.stop_probes();
        for (_, stop) in self.draining.values() {
            stop.send_replace(Command::Shutdown);
        }
        for (_, (stop, _)) in self.active.drain() {
            stop.send_replace(Command::Shutdown);
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop_probes();
    }
}

pub(crate) struct Prepared {
    policies: HashMap<Key, Policy>,
    probes: Vec<ActiveProbe>,
    limit_zones: stream::LimitZones,
    stream_logs: bool,
    added: Vec<(Key, SocketOptions, Socket)>,
}

impl Prepared {
    pub(crate) async fn prepare(
        current: Option<&Config>,
        next: &Config,
        draining: &[Key],
        resolver: Option<Arc<dns::Resolver>>,
        bind: bool,
        retained_zones: Option<&stream::LimitZones>,
    ) -> Result<Self> {
        let active = current.map(sockets).unwrap_or_default();
        let candidates = sockets(next);
        if active.len() != candidates.len()
            || active.keys().any(|key| !candidates.contains_key(key))
        {
            ensure!(
                draining.is_empty(),
                "wait for the retired listener generation before another topology change"
            );
        }
        for (key, candidate) in &candidates {
            if let Some(existing) = active.get(key) {
                ensure!(
                    existing == candidate,
                    "changing protocol ownership or reuse_port on a retained binding requires restart"
                );
            } else {
                ensure!(
                    active
                        .keys()
                        .chain(draining)
                        .all(|active| !key.overlaps(*active)),
                    "new Stream or mail binding overlaps an active or draining socket"
                );
            }
        }

        let mut policies = HashMap::new();
        let mut probes = Vec::new();
        let mut limit_zones = HashMap::new();
        let mut stream_logs = false;
        if cfg!(feature = "stream") {
            if let Some(config) = &next.stream {
                stream_logs = config.has_session_logs();
                for name in &config.limit_conn_zones {
                    let zone = retained_zones
                        .and_then(|zones| zones.get(name))
                        .cloned()
                        .unwrap_or_else(|| Arc::new(crate::admission::PeerGate::new(usize::MAX)));
                    limit_zones.insert(name.clone(), zone);
                }
                let tls = stream::prepare_tls(Some(config)).await?;
                stream::compile_listeners(
                    config,
                    resolver.clone(),
                    tls,
                    &mut policies,
                    &mut probes,
                    &limit_zones,
                )?;
            }
        }
        if cfg!(feature = "mail") {
            for (settings, listener) in next
                .mail
                .iter()
                .zip(mail::prepare(&next.mail, next.mail_defaults.as_ref(), resolver).await?)
            {
                let listener = Arc::new(listener);
                listener.register_probes(&mut probes);
                policies.insert(Key::Tcp(settings.listen), Policy::Mail(listener));
            }
        }

        let mut added = Vec::new();
        if bind {
            for (&key, &options) in &candidates {
                if !active.contains_key(&key) {
                    added.push((key, options, Socket::bind(key, options)?));
                }
            }
        }
        Ok(Self {
            policies,
            probes,
            limit_zones,
            stream_logs,
            added,
        })
    }

    pub(crate) fn publish(
        self,
        supervisor: &mut Supervisor,
        tasks: &mut JoinSet<Result<()>>,
        metrics: &Metrics,
    ) {
        let desired = self.policies.keys().copied().collect();
        if self.stream_logs {
            supervisor.stream_logger.activate();
        }
        supervisor.stop_probes();
        supervisor.limit_zones = self.limit_zones;
        supervisor.policies.send_replace(self.policies);
        if !self.probes.is_empty() {
            supervisor.probes = Some(tokio::spawn(ActiveProbe::run_generation(
                self.probes,
                supervisor.probe_limit.clone(),
            )));
        }
        supervisor.retire_removed(&desired);
        for (key, options, socket) in self.added {
            let policies = supervisor.policies.subscribe();
            let buffers = supervisor.stream_buffers.clone();
            let stream_logger = supervisor.stream_logger.clone();
            match (options, socket) {
                (SocketOptions::StreamTcp(_), Socket::Tcp(socket)) => {
                    let counters = metrics.tcp.as_ref().expect("Stream TCP counters").clone();
                    supervisor.start(key, tasks, |stop| {
                        stream::tcp::serve(
                            key,
                            socket,
                            policies,
                            stop,
                            counters,
                            buffers,
                            stream_logger,
                        )
                    });
                }
                (SocketOptions::StreamUdp(_), Socket::Udp(socket)) => {
                    let counters = metrics.udp.as_ref().expect("Stream UDP counters").clone();
                    supervisor.start(key, tasks, |stop| {
                        stream::udp::serve(
                            key,
                            socket,
                            policies,
                            stop,
                            counters,
                            buffers,
                            stream_logger,
                        )
                    });
                }
                (SocketOptions::Mail, Socket::Tcp(socket)) => {
                    let counters = metrics.mail.as_ref().expect("mail counters").clone();
                    supervisor.start(key, tasks, |stop| {
                        mail::serve(key, socket, policies, stop, counters)
                    });
                }
                _ => unreachable!("listener socket type was checked during preparation"),
            }
        }
    }
}
