//! TLS-gated SMTP, IMAP and POP3 negotiation and authenticated relaying.
mod auth;
pub(crate) mod config;
mod protocol;
mod wire;

use crate::{
    listeners::{Command, Key, Policies, Policy},
    resilience::{probe_result, ActiveHealth, ActiveProbe},
    stream, tls, ClientIo,
};
use anyhow::{Context, Result};
use auth::{Decision, Service};
use config::{Defaults, Settings, TlsMode};
use protocol::{authentication_reply, Attempt, Event, Negotiation};
use rustls::pki_types::ServerName;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::{timeout_at, Instant},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use wire::Wire;

#[derive(Default)]
pub(crate) struct Counters {
    pub(crate) accepted: AtomicU64,
    pub(crate) active: AtomicU64,
    pub(crate) rejected: AtomicU64,
    pub(crate) authenticated: AtomicU64,
    pub(crate) denied: AtomicU64,
    pub(crate) failures: AtomicU64,
}

struct Active(Arc<Counters>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

pub(crate) struct Listener {
    config: Settings,
    server_name: String,
    tls: TlsAcceptor,
    auth: Service,
    backends: HashMap<SocketAddr, Backend>,
    resolver: Option<Arc<crate::dns::Resolver>>,
}

struct Backend {
    starttls: bool,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    dns_address: Option<String>,
    dns_cursor: AtomicUsize,
    circuit: Option<Arc<crate::resilience::Circuit>>,
    active_health: Option<Arc<ActiveHealth>>,
}

pub(crate) async fn prepare(
    specs: &[Settings],
    defaults: Option<&Defaults>,
    resolver: Option<Arc<crate::dns::Resolver>>,
) -> Result<Vec<Listener>> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    let specs = specs.to_owned();
    let defaults = defaults.cloned().unwrap_or_default();
    tokio::task::spawn_blocking(move || -> Result<_> {
        specs
            .into_iter()
            .map(|spec| Listener::prepare(spec, &defaults, resolver.clone()))
            .collect()
    })
    .await
    .context("mail preparation task")?
}

pub(crate) async fn serve(
    key: Key,
    listener: TcpListener,
    policies: Policies,
    mut shutdown: watch::Receiver<Command>,
    counters: Arc<Counters>,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept() => {
                let (client, peer) = accepted.context("mail accept")?;
                let service = match policies.borrow().get(&key) {
                    Some(Policy::Mail(service)) => service.clone(),
                    _ => continue,
                };
                if tasks.len() >= service.config.max_connections {
                    counters.rejected.fetch_add(1, Relaxed);
                    continue;
                }
                let cancel = shutdown.clone();
                counters.accepted.fetch_add(1, Relaxed);
                counters.active.fetch_add(1, Relaxed);
                let active = Active(counters.clone());
                tasks.spawn(async move {
                    service.session(client, peer, cancel, active).await;
                });
            }
        }
    }
    drop(listener);
    while tasks.join_next().await.is_some() {}
    Ok(())
}

impl Listener {
    fn prepare(
        config: Settings,
        defaults: &Defaults,
        resolver: Option<Arc<crate::dns::Resolver>>,
    ) -> Result<Self> {
        let tls = TlsAcceptor::from(tls::load_raw_server(config.tls(defaults)?, &[])?);
        let auth = Service::new(
            config.auth_url(defaults)?,
            Duration::from_millis(config.auth_timeout_ms),
            resolver.clone(),
        )?;
        let mut backends = HashMap::with_capacity(config.backends.len());
        for backend in &config.backends {
            let tls = backend
                .tls
                .as_ref()
                .map(|client| -> Result<_> {
                    let name = tls::server_name(client)?;
                    let connector = TlsConnector::from(tls::load_raw_client(client, &[])?);
                    Ok((connector, name))
                })
                .transpose()?;
            backends.insert(
                backend.address,
                Backend {
                    starttls: backend.tls_mode == Some(TlsMode::Starttls),
                    tls,
                    dns_address: backend.dns_address.clone(),
                    dns_cursor: AtomicUsize::new(0),
                    circuit: backend.connect_resilience.as_ref().map(|policy| {
                        policy.compile(crate::balance::hash(backend.address.to_string().as_bytes()))
                    }),
                    active_health: backend.active_health.as_ref().map(|_| Arc::default()),
                },
            );
        }
        Ok(Self {
            server_name: config.server_name(defaults).to_owned(),
            config,
            tls,
            auth,
            backends,
            resolver,
        })
    }

    async fn session(
        &self,
        client: TcpStream,
        peer: SocketAddr,
        mut shutdown: watch::Receiver<crate::listeners::Command>,
        active: Active,
    ) {
        let start = Instant::now();
        let auth_deadline = start + Duration::from_millis(self.config.auth_timeout_ms);
        let session_deadline = start + Duration::from_millis(self.config.session_timeout_ms);
        let result = tokio::select! {
            biased;
            _ = shutdown.changed() => return,
            result = timeout_at(auth_deadline, self.authenticate(client, peer, &active.0)) => result,
        };
        match result {
            Ok(Ok(Some((client, origin)))) => {
                let _ = stream::tcp::relay(
                    client,
                    origin,
                    stream::tcp::RelaySettings {
                        buffer: 8192,
                        idle: Duration::from_millis(self.config.idle_timeout_ms),
                        deadline: session_deadline,
                        rates: [0, 0],
                    },
                    Vec::new(),
                    None,
                )
                .await;
            }
            Ok(Ok(None)) => {}
            Ok(Err(_)) | Err(_) => {
                active.0.failures.fetch_add(1, Relaxed);
            }
        }
    }

    async fn authenticate(
        &self,
        client: TcpStream,
        peer: SocketAddr,
        counters: &Counters,
    ) -> Result<Option<(Wire, Wire)>> {
        client.set_nodelay(true)?;
        let mut secure = self.config.tls_mode == TlsMode::Implicit;
        let io: Box<dyn ClientIo> = if secure {
            Box::new(self.tls.accept(client).await?)
        } else {
            Box::new(client)
        };
        let mut wire = BufReader::with_capacity(2048, io);
        let mut negotiation = Negotiation::new(
            self.config.protocol,
            &self.config.auth_mechanisms,
            &self.server_name,
        );
        negotiation.greeting(&mut wire).await?;
        let mut number = 0;
        loop {
            match negotiation.event(&mut wire, secure).await? {
                Event::Quit => return Ok(None),
                Event::Upgrade(reply) => {
                    // Any bytes read past the upgrade command belong to the insecure transcript.
                    anyhow::ensure!(wire.buffer().is_empty(), "pipelined mail TLS upgrade");
                    wire::send(&mut wire, &reply).await?;
                    let socket = self.tls.accept(wire.into_inner()).await?;
                    wire = BufReader::with_capacity(2048, Box::new(socket) as Box<dyn ClientIo>);
                    secure = true;
                    negotiation.upgraded();
                }
                Event::Authenticate(attempt) => {
                    debug_assert!(secure);
                    number += 1;
                    match self.login(peer, negotiation.helo(), number, &attempt).await {
                        Ok(Some(origin)) => {
                            authentication_reply(
                                self.config.protocol,
                                &mut wire,
                                &attempt,
                                Some(true),
                            )
                            .await?;
                            counters.authenticated.fetch_add(1, Relaxed);
                            return Ok(Some((wire, origin)));
                        }
                        Ok(None) => {
                            counters.denied.fetch_add(1, Relaxed);
                            authentication_reply(
                                self.config.protocol,
                                &mut wire,
                                &attempt,
                                Some(false),
                            )
                            .await?;
                            if number >= 3 {
                                return Ok(None);
                            }
                        }
                        Err(_) => {
                            authentication_reply(self.config.protocol, &mut wire, &attempt, None)
                                .await?;
                            anyhow::bail!("mail authentication dependency failed");
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn register_probes(self: &Arc<Self>, probes: &mut Vec<ActiveProbe>) {
        for config in &self.config.backends {
            if let Some(policy) = &config.active_health {
                let address = config.address;
                let listener = self.clone();
                probes.push(ActiveProbe::new(
                    policy.clone(),
                    self.backends[&address].active_health.clone().unwrap(),
                    crate::balance::hash(address.to_string().as_bytes()),
                    move || {
                        let listener = listener.clone();
                        async move { probe_result(listener.probe_backend(address).await) }
                    },
                ));
            }
        }
    }

    async fn probe_backend(&self, address: SocketAddr) -> Result<()> {
        let backend = &self.backends[&address];
        let health = backend
            .active_health
            .as_ref()
            .expect("configured mail probe");
        let transport = self
            .connect_backend(address, backend, &health.dns_cursor)
            .await?;
        if !backend.starttls {
            let mut wire = BufReader::with_capacity(2048, transport);
            protocol::backend_greeting(self.config.protocol, &mut wire).await?;
        }
        Ok(())
    }

    async fn connect_backend(
        &self,
        address: SocketAddr,
        backend: &Backend,
        dns_cursor: &AtomicUsize,
    ) -> Result<Box<dyn ClientIo>> {
        let (destination, token) = if let Some(destination) = &backend.dns_address {
            let (address, token) = self
                .resolver
                .as_ref()
                .expect("validated mail DNS")
                .choose(destination, dns_cursor)
                .await?;
            (address, Some(token))
        } else {
            (address, None)
        };
        let socket = TcpStream::connect(destination).await?;
        anyhow::ensure!(
            crate::dns::Address::current(&token),
            "retired mail DNS address"
        );
        socket.set_nodelay(true)?;
        let io: Box<dyn ClientIo> = if let Some((connector, name)) = &backend.tls {
            if backend.starttls {
                let mut plain =
                    BufReader::with_capacity(2048, Box::new(socket) as Box<dyn ClientIo>);
                protocol::backend_starttls(self.config.protocol, &mut plain).await?;
                Box::new(connector.connect(name.clone(), plain.into_inner()).await?)
            } else {
                Box::new(connector.connect(name.clone(), socket).await?)
            }
        } else {
            Box::new(socket)
        };
        anyhow::ensure!(
            crate::dns::Address::current(&token),
            "retired mail DNS address after TLS handshake"
        );
        Ok::<_, anyhow::Error>(io)
    }

    async fn login(
        &self,
        peer: SocketAddr,
        helo: Option<&str>,
        number: u8,
        attempt: &Attempt,
    ) -> Result<Option<Wire>> {
        const MAX_AUTH_SERVICE_REQUESTS: u8 = 3;
        let mut requests = 0;
        let (address, override_credentials) = loop {
            requests += 1;
            match self
                .auth
                .check(
                    self.config.protocol,
                    peer.ip(),
                    helo,
                    number,
                    &attempt.credentials,
                )
                .await?
            {
                Decision::Connect(address, credentials) => break (address, credentials),
                Decision::Reject(delay) => {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    return Ok(None);
                }
                Decision::Wait(delay) => {
                    anyhow::ensure!(
                        requests < MAX_AUTH_SERVICE_REQUESTS,
                        "mail auth service polling limit"
                    );
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        };
        let backend = self
            .backends
            .get(&address)
            .context("mail backend outside allowlist")?;
        anyhow::ensure!(
            backend
                .active_health
                .as_ref()
                .is_none_or(|health| health.eligible()),
            "mail backend failed active health checks"
        );
        let probe = backend
            .circuit
            .as_ref()
            .map(|circuit| {
                circuit
                    .begin(std::time::Instant::now())
                    .context("mail backend connection circuit open")
            })
            .transpose()?;
        let connect = self.connect_backend(address, backend, &backend.dns_cursor);
        let connected = if probe.is_some() {
            let budget = Duration::from_millis((self.config.auth_timeout_ms / 2).min(5000));
            match tokio::time::timeout(budget, connect).await {
                Ok(result) => result,
                Err(_) => Err(anyhow::anyhow!("mail backend connection deadline")),
            }
        } else {
            connect.await
        };
        if let Some(probe) = probe {
            let local_exhaustion = connected
                .as_ref()
                .err()
                .and_then(|error| error.downcast_ref::<std::io::Error>())
                .is_some_and(crate::resilience::local_socket_exhaustion);
            if !local_exhaustion {
                probe.finish(connected.is_ok(), std::time::Instant::now());
            }
        }
        let io = connected?;
        let mut origin = BufReader::with_capacity(2048, io);
        if !backend.starttls {
            protocol::backend_greeting(self.config.protocol, &mut origin).await?;
        }
        let credentials = override_credentials
            .as_ref()
            .unwrap_or(&attempt.credentials);
        protocol::backend_login(self.config.protocol, &mut origin, credentials).await?;
        Ok(Some(origin))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn smtp_probe_eligibility_tracks_greeting_thresholds() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let cert = directory.path().join("origin.pem");
        let key = directory.path().join("origin-key.pem");
        let generated = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()?;
        anyhow::ensure!(
            generated.status.success(),
            "synthetic TLS certificate generation failed"
        );

        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let address = origin.local_addr()?;
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "listen": "127.0.0.1:1587", "protocol": "smtp", "tls_mode": "implicit",
            "tls": {"cert_file": cert, "key_file": key},
            "auth_http": "http://127.0.0.1:9080/auth", "auth_mechanisms": ["plain"],
            "backends": [{
                "address": address, "tls": {"server_name": "localhost", "ca_file": cert},
                "active_health": {"interval_ms": 300, "timeout_ms": 150, "failures": 2, "successes": 2}
            }]
        }))?;
        settings.validate(&Defaults::default(), false)?;
        let service = Arc::new(Listener::prepare(settings, &Defaults::default(), None)?);
        let health = service.backends[&address].active_health.as_ref().unwrap();
        let mut probes = Vec::new();
        service.register_probes(&mut probes);
        assert_eq!(probes.len(), 1);
        let semaphore = tokio::sync::Semaphore::new(1);
        let acceptor = service.tls.clone();
        let mut eligibility = vec![health.eligible()];

        for (code, expected) in [(421, true), (421, false), (220, false), (220, true)] {
            let respond = async {
                let (socket, _) = origin.accept().await?;
                let mut tls = acceptor.accept(socket).await?;
                tls.write_all(format!("{code} fixture SMTP\r\n").as_bytes())
                    .await?;
                match tls.read(&mut [0]).await {
                    Ok(0) => Ok(()),
                    Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(()),
                    outcome => {
                        anyhow::bail!("unexpected application data from SMTP probe: {outcome:?}")
                    }
                }
            };
            let ((), response) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(probes[0].run_once_for_test(&semaphore), respond)
            })
            .await?;
            response?;
            assert_eq!(health.eligible(), expected, "after SMTP {code}");
            eligibility.push(health.eligible());
        }
        assert!(eligibility[0]);
        println!("SMTP TLS greetings: [421, 421, 220, 220]; eligibility: {eligibility:?}; probe bytes: 0");
        Ok(())
    }
}
