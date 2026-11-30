use super::{
    config::{access_allowed, Passthrough, TcpOptions, MAX_CONNECT_ATTEMPTS},
    ms, proxy_encode,
    proxy_protocol::{self, Addresses},
    rate_delay, reserve_limits, Counters, Group, Limit, Selection, Session, SessionLog,
    SessionLogger, TransferCounts,
};
use crate::{
    admission::PeerGate,
    expression::StreamExpression,
    listeners::{Command, Key, Policies, Policy},
};
use anyhow::{bail, ensure, Context, Result};
use rustls::server::Acceptor;
use socket2::{SockRef, TcpKeepalive};
use std::{
    collections::HashMap,
    future::Future,
    io::{self, Cursor},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{self as aio, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpSocket, TcpStream, UnixStream},
    sync::{watch, Semaphore},
    task::JoinSet,
    time::{sleep_until, timeout_at, Instant, Sleep},
};

type Match = (Option<String>, Option<Vec<u8>>, Arc<Group>);

struct Routes {
    rules: Vec<Match>,
    non_tls: Option<Arc<Group>>,
    bytes: usize,
    deadline: Duration,
}

pub(crate) struct Listener {
    options: TcpOptions,
    limits: Vec<Limit>,
    default: Option<Arc<Group>>,
    response: Option<ReturnPayload>,
    routes: Option<Routes>,
    downstream_tls: Option<tokio_rustls::TlsAcceptor>,
    handshake_timeout: Duration,
}

pub(super) enum ReturnPayload {
    Text(String),
    Expression(StreamExpression),
}

pub(crate) async fn serve(
    key: Key,
    socket: TcpListener,
    policies: Policies,
    mut shutdown: watch::Receiver<Command>,
    counters: Arc<Counters>,
    buffers: Arc<Semaphore>,
    logger: Arc<SessionLogger>,
) -> Result<()> {
    let Key::Tcp(listen) = key else {
        unreachable!("TCP listener key")
    };
    let peers = Arc::new(PeerGate::new(usize::MAX));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            complete = tasks.join_next(), if !tasks.is_empty() => {
                complete.expect("active TCP task")?;
            }
            accepted = socket.accept() => {
                let (client, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) if matches!(err.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted) => continue,
                    Err(err) if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)) => {
                        tokio::select! {
                            _ = shutdown.changed() => break,
                            _ = tokio::time::sleep(ms(100)) => {}
                        }
                        continue;
                    }
                    Err(err) => return Err(err).context("stream TCP accept"),
                };
                let listener = match policies.borrow().get(&key) {
                    Some(Policy::Tcp(listener)) => listener.clone(),
                    _ => continue,
                };
                let options = &listener.options;
                if options.proxy_in.is_none() && !access_allowed(&options.access, peer.ip()) {
                    counters.rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let admitted = (tasks.len() < options.max_sessions)
                    .then(|| peers.enter_with_limit(peer.ip(), options.max_sessions_per_ip.unwrap_or(usize::MAX)))
                    .flatten()
                    .and_then(|peer| {
                        let preread = listener.routes.as_ref().map_or(0, |routes| 2 * routes.bytes);
                        let charge = options.buffer_charge(preread);
                        let memory = buffers.clone().try_acquire_many_owned(charge).ok()?;
                        Some((peer, memory))
                    });
                let Some((peer_slot, memory)) = admitted else {
                    counters.rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let accounting = Session::new(counters.clone());
                let started = Instant::now();
                let logger = (options.session_log == Some(true)).then(|| logger.clone());
                tasks.spawn(async move {
                    let _admission = (peer_slot, memory);
                    let mut log = logger.as_ref().map(|_| SessionLog::new(peer, listen, started));
                    let result = listener.forward(client, started, &accounting.0, log.as_mut()).await;
                    if let (Some(logger), Some(mut log)) = (logger, log) {
                        if result.is_err() {
                            log.outcome = "failed";
                        }
                        logger.emit("tcp", log, &accounting.0);
                    }
                });
            }
        }
    }
    drop(socket);
    while let Some(result) = tasks.join_next().await {
        result?;
    }
    Ok(())
}

impl Listener {
    pub(super) fn plain(
        group: Option<Arc<Group>>,
        response: Option<ReturnPayload>,
        limits: Vec<Limit>,
        options: TcpOptions,
        downstream_tls: Option<tokio_rustls::TlsAcceptor>,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            options,
            limits,
            default: group,
            response,
            routes: None,
            downstream_tls,
            handshake_timeout,
        }
    }

    pub(super) fn tls(
        config: Passthrough,
        limits: Vec<Limit>,
        groups: &HashMap<&str, Arc<Group>>,
    ) -> Self {
        let rules = config
            .routes
            .into_iter()
            .map(|rule| {
                (
                    rule.sni.map(|s| s.to_ascii_lowercase()),
                    rule.alpn.map(String::into_bytes),
                    groups[rule.upstream.as_str()].clone(),
                )
            })
            .collect();
        Self {
            options: config.options,
            limits,
            response: None,
            default: config
                .default_upstream
                .map(|name| groups[name.as_str()].clone()),
            downstream_tls: None,
            handshake_timeout: Duration::ZERO,
            routes: Some(Routes {
                rules,
                non_tls: config
                    .non_tls_upstream
                    .map(|name| groups[name.as_str()].clone()),
                bytes: config.preread_bytes,
                deadline: ms(config.preread_timeout),
            }),
        }
    }

    async fn forward(
        &self,
        mut client: TcpStream,
        started: Instant,
        counters: &Counters,
        mut log: Option<&mut SessionLog>,
    ) -> Result<()> {
        let opts = &self.options;
        let deadline = started + ms(opts.session_timeout);
        apply_options(&client, opts)?;
        let socket_peer = client.peer_addr()?;
        let socket_addrs = Addresses {
            source: socket_peer,
            destination: client.local_addr()?,
        };
        let forwarded = if let Some(inbound) = &opts.proxy_in {
            ensure!(
                inbound.trusted_peers.contains(socket_peer.ip()),
                "untrusted PROXY peer"
            );
            timeout_at(
                deadline.min(started + ms(inbound.header_timeout)),
                read_proxy(&mut client, inbound.max_header_bytes),
            )
            .await??
        } else {
            None
        };
        let addresses = forwarded.unwrap_or(socket_addrs);
        if let Some(log) = log.as_mut() {
            log.client = addresses.source;
            log.listener = socket_addrs.destination;
        }
        if opts.proxy_in.is_some() && !access_allowed(&opts.access, addresses.source.ip()) {
            counters.rejected.fetch_add(1, Ordering::Relaxed);
            if let Some(log) = log {
                log.outcome = "rejected";
            }
            return Ok(());
        }
        let Some(_limits) = reserve_limits(&self.limits, addresses.source.ip()) else {
            counters.rejected.fetch_add(1, Ordering::Relaxed);
            if let Some(log) = log {
                log.outcome = "rejected";
            }
            return Ok(());
        };
        let (group, preread) = if let Some(routes) = &self.routes {
            let (hello, original) = timeout_at(
                deadline.min(Instant::now() + routes.deadline),
                read_hello(&mut client, routes.bytes, routes.non_tls.is_some()),
            )
            .await??;
            let group = if let Some(hello) = hello {
                let hello = hello.client_hello();
                routes
                    .rules
                    .iter()
                    .find(|(name, alpn, _)| {
                        name.as_ref().is_none_or(|name| {
                            hello
                                .server_name()
                                .is_some_and(|sni| name.eq_ignore_ascii_case(sni))
                        }) && alpn.as_ref().is_none_or(|protocol| {
                            hello
                                .alpn()
                                .is_some_and(|mut list| list.any(|id| id == protocol))
                        })
                    })
                    .map(|(_, _, group)| group)
                    .or(self.default.as_ref())
            } else {
                routes.non_tls.as_ref()
            }
            .context("no Stream preread route")?;
            (Some(group), original)
        } else {
            (self.default.as_ref(), Vec::new())
        };
        let client = if let Some(acceptor) = &self.downstream_tls {
            let handshake = deadline.min(Instant::now() + self.handshake_timeout);
            Ok(timeout_at(handshake, acceptor.accept(client)).await??)
        } else {
            Err(client)
        };
        if let Some(response) = &self.response {
            let evaluated;
            let bytes = match response {
                ReturnPayload::Text(text) => text.as_bytes(),
                ReturnPayload::Expression(expression) => {
                    evaluated = expression.evaluate(
                        addresses.source,
                        socket_addrs.source,
                        socket_addrs.destination,
                        forwarded.map(|address| address.source),
                    )?;
                    &evaluated
                }
            };
            let deadline = deadline.min(Instant::now() + ms(opts.idle_timeout));
            let downloaded = log.map(|log| &mut log.counts.downloaded);
            return match client {
                Ok(secure) => write_return(secure, bytes, deadline, downloaded).await,
                Err(plain) => write_return(plain, bytes, deadline, downloaded).await,
            };
        }
        let group = group.expect("validated Stream proxy handler");
        let retry_budget = if opts.retry_timeout == 0 {
            opts.connect_timeout
        } else {
            opts.retry_timeout
        };
        let retry_deadline = deadline.min(Instant::now() + ms(retry_budget));
        let (selection, mut upstream, dns) =
            connect(group, addresses.source.ip(), opts, retry_deadline, counters).await?;
        let member = selection.index;
        let connect_deadline = if opts.retry_timeout == 0 {
            retry_deadline
        } else {
            deadline.min(Instant::now() + ms(opts.connect_timeout))
        };

        // From this point on, a PROXY line or application bytes may have reached
        // the endpoint. Errors retire this session without selecting a new one.
        let setup = async {
            ensure!(
                crate::dns::Address::current(&dns),
                "retired Stream DNS address"
            );
            if let Some(version) = opts.proxy_out {
                upstream
                    .write_all(proxy_encode::encode(version, addresses).as_ref())
                    .await?;
            }
            if let Some((connector, name)) = &group.tls {
                let handshake = connect_deadline.min(Instant::now() + self.handshake_timeout);
                upstream = Box::new(
                    timeout_at(handshake, connector.connect(name.clone(), upstream)).await??,
                );
            }
            ensure!(
                crate::dns::Address::current(&dns),
                "retired Stream DNS address"
            );
            if opts.upload_rate == 0 {
                write_counted(
                    &mut upstream,
                    &preread,
                    log.as_mut().map(|log| &mut log.counts.uploaded),
                )
                .await?;
            }
            Ok::<_, anyhow::Error>(upstream)
        };
        let upstream = match timeout_at(connect_deadline, setup).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                group.fail(member, opts.failure_cooldown, counters);
                return Err(error);
            }
            Err(error) => {
                if connect_deadline < deadline {
                    group.fail(member, opts.failure_cooldown, counters);
                }
                return Err(error.into());
            }
        };
        let preread = if opts.upload_rate == 0 {
            Vec::new()
        } else {
            preread
        };
        let settings = RelaySettings {
            buffer: opts.buffer_bytes,
            idle: ms(opts.idle_timeout),
            deadline,
            rates: [opts.upload_rate, opts.download_rate],
        };
        let counts = log.map(|log| &mut log.counts);
        let result = match client {
            Ok(secure) => relay(secure, upstream, settings, preread, counts).await,
            Err(plain) => relay(plain, upstream, settings, preread, counts).await,
        };
        if let Err(error) = result {
            if error.upstream {
                group.fail(member, opts.failure_cooldown, counters);
            }
            return Err(error.cause.into());
        }
        Ok(())
    }
}

async fn write_return(
    mut client: impl crate::ClientIo,
    payload: &[u8],
    deadline: Instant,
    downloaded: Option<&mut u64>,
) -> Result<()> {
    timeout_at(deadline, async {
        write_counted(&mut client, payload, downloaded).await?;
        client.shutdown().await
    })
    .await??;
    Ok(())
}

async fn write_counted(
    socket: &mut (impl AsyncWrite + Unpin),
    mut payload: &[u8],
    count: Option<&mut u64>,
) -> io::Result<()> {
    let Some(count) = count else {
        return socket.write_all(payload).await;
    };
    while !payload.is_empty() {
        let written = socket.write(payload).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        *count += written as u64;
        payload = &payload[written..];
    }
    Ok(())
}

async fn connect(
    group: &Arc<Group>,
    source: std::net::IpAddr,
    options: &TcpOptions,
    deadline: Instant,
    counters: &Counters,
) -> Result<(
    Selection,
    Box<dyn crate::ClientIo>,
    Option<crate::dns::Address>,
)> {
    let mut selected = [0; MAX_CONNECT_ATTEMPTS];
    let mut last = None;
    let attempts = options.connect_attempts.min(group.members.len());
    for index in 0..attempts {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let Some(selection) = group.select(source, &selected[..index]) else {
            break;
        };
        let member = selection.index;
        selected[index] = member;
        let attempt_deadline = if options.retry_timeout == 0 {
            now + (deadline - now) / (attempts - index) as u32
        } else {
            deadline.min(now + ms(options.connect_timeout))
        };
        let selected = &group.members[member];
        let probe = match &selected.circuit {
            Some(circuit) => match circuit.begin(std::time::Instant::now()) {
                Some(probe) => Some(probe),
                None => continue,
            },
            None => None,
        };
        let endpoint = &selected.endpoint;
        let connect = async {
            let (address, dns) = group.address(member).await?;
            let io: Box<dyn crate::ClientIo> = if let Some(address) = address {
                let stream = if let Some(local) = options.source_bind {
                    if local.is_ipv4() != address.is_ipv4() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "TCP source bind and upstream address families differ",
                        ));
                    }
                    let socket = if address.is_ipv4() {
                        TcpSocket::new_v4()?
                    } else {
                        TcpSocket::new_v6()?
                    };
                    socket.bind(local)?;
                    socket.connect(address).await?
                } else {
                    TcpStream::connect(address).await?
                };
                apply_options(&stream, options)?;
                Box::new(stream)
            } else {
                Box::new(UnixStream::connect(endpoint.unix.as_ref().unwrap()).await?)
            };
            if !crate::dns::Address::current(&dns) {
                return Err(io::Error::other("retired Stream DNS address"));
            }
            Ok::<_, io::Error>((io, dns))
        };
        let error = match timeout_at(attempt_deadline, connect).await {
            Ok(Ok((io, dns))) => {
                if let Some(probe) = probe {
                    probe.finish(true, std::time::Instant::now());
                }
                return Ok((selection, io, dns));
            }
            Ok(Err(error)) => {
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                ) {
                    return Err(error.into());
                }
                error.into()
            }
            Err(error) => anyhow::Error::from(error),
        };
        if let Some(probe) = probe {
            probe.finish(false, std::time::Instant::now());
            counters.upstream_failures.fetch_add(1, Ordering::Relaxed);
        } else {
            group.fail(member, options.failure_cooldown, counters);
        }
        last = Some(error);
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no eligible TCP upstream before connect deadline")))
}

fn apply_options(socket: &TcpStream, options: &TcpOptions) -> io::Result<()> {
    socket.set_nodelay(options.nodelay)?;
    let socket = SockRef::from(socket);
    if let Some(secs) = options.keepalive_secs {
        socket.set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(secs)))?;
    }
    if let Some(bytes) = options.receive_buffer_bytes {
        socket.set_recv_buffer_size(bytes)?;
    }
    if let Some(bytes) = options.send_buffer_bytes {
        socket.set_send_buffer_size(bytes)?;
    }
    Ok(())
}

async fn read_proxy(client: &mut TcpStream, limit: usize) -> Result<Option<Addresses>> {
    let first = client.read_u8().await?;
    if first == b'P' {
        let mut header = [0; proxy_protocol::V1_MAX];
        header[0] = first;
        for i in 1..limit.min(header.len()) {
            header[i] = client.read_u8().await?;
            if header[i - 1..=i] == *b"\r\n" {
                return proxy_protocol::parse_v1(&header[..=i])
                    .map_err(|_| anyhow::anyhow!("invalid PROXY v1 header"));
            }
        }
        bail!("oversized PROXY v1 header");
    }
    ensure!(first == b'\r', "invalid PROXY signature");
    let mut prefix = [0; 16];
    prefix[0] = first;
    client.read_exact(&mut prefix[1..]).await?;
    let length = proxy_protocol::v2_length(&prefix)
        .map_err(|_| anyhow::anyhow!("invalid PROXY v2 prefix"))?;
    ensure!(length <= limit - prefix.len(), "oversized PROXY v2 header");
    let mut header = vec![0; prefix.len() + length];
    header[..prefix.len()].copy_from_slice(&prefix);
    client.read_exact(&mut header[prefix.len()..]).await?;
    proxy_protocol::parse_v2(&header).map_err(|_| anyhow::anyhow!("invalid PROXY v2 header"))
}

async fn read_hello(
    client: &mut TcpStream,
    limit: usize,
    allow_plain: bool,
) -> Result<(Option<rustls::server::Accepted>, Vec<u8>)> {
    let mut acceptor = Acceptor::default();
    let mut original = Vec::with_capacity(limit);
    let mut buffer = [0u8; 4096];
    while original.len() < limit {
        let chunk = (limit - original.len()).min(buffer.len());
        let count = client.read(&mut buffer[..chunk]).await?;
        ensure!(count != 0, "truncated TLS ClientHello");
        let first = original.is_empty();
        original.extend_from_slice(&buffer[..count]);
        // Potential TLS records and legacy SSLv2 framing still take the
        // strict parser path when a plaintext destination is configured.
        if first && allow_plain && buffer[0] < 0x80 && !matches!(buffer[0], 0x14..=0x18) {
            return Ok((None, original));
        }
        let mut input = Cursor::new(&buffer[..count]);
        while input.position() < count as u64 {
            ensure!(
                acceptor.read_tls(&mut input)? != 0,
                "invalid TLS record stream"
            );
            match acceptor.accept() {
                Ok(Some(hello)) => return Ok((Some(hello), original)),
                Ok(None) => {}
                Err((err, _)) => return Err(err.into()),
            }
        }
    }
    bail!("TLS preread byte limit exceeded");
}

struct Progress<'a, Io> {
    io: Io,
    preread: Cursor<Vec<u8>>,
    rate: Option<WriteRate>,
    written: Option<&'a mut u64>,
    epoch: Instant,
    last: &'a AtomicU64,
    upstream_error: Option<&'a AtomicBool>,
}

struct WriteRate {
    bytes_per_second: u32,
    next: Pin<Box<Sleep>>,
}

impl WriteRate {
    fn new(bytes_per_second: u32, now: Instant) -> Option<Self> {
        (bytes_per_second != 0).then(|| Self {
            bytes_per_second,
            next: Box::pin(sleep_until(now)),
        })
    }
}

impl<Io> Progress<'_, Io> {
    fn wrote(&self) {
        self.last
            .store(self.epoch.elapsed().as_micros() as u64, Ordering::Relaxed);
    }

    fn error(&self) {
        if let Some(error) = self.upstream_error {
            error.store(true, Ordering::Relaxed);
        }
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for Progress<'_, Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let prefix = self.preread.position() as usize;
        let count = (self.preread.get_ref().len() - prefix).min(buf.remaining());
        if count != 0 {
            buf.put_slice(&self.preread.get_ref()[prefix..prefix + count]);
            self.preread.set_position((prefix + count) as u64);
            return Poll::Ready(Ok(()));
        }
        let result = Pin::new(&mut self.io).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Err(_))) {
            self.error();
        }
        result
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for Progress<'_, Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let buf = if let Some(rate) = &mut self.rate {
            if rate.next.deadline() > Instant::now() && rate.next.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            &buf[..buf.len().min(rate.bytes_per_second as usize)]
        } else {
            buf
        };
        let result = Pin::new(&mut self.io).poll_write(cx, buf);
        match &result {
            Poll::Ready(Ok(count)) if *count > 0 => {
                if let Some(total) = &mut self.written {
                    **total += *count as u64;
                }
                if let Some(rate) = &mut self.rate {
                    rate.next
                        .as_mut()
                        .reset(Instant::now() + rate_delay(*count, rate.bytes_per_second));
                }
                self.wrote();
            }
            Poll::Ready(Err(_)) => self.error(),
            _ => {}
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_flush(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.error();
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_shutdown(cx);
        match &result {
            Poll::Ready(Ok(())) => self.wrote(),
            Poll::Ready(Err(_)) => self.error(),
            _ => {}
        }
        result
    }
}

pub(crate) struct RelayError {
    cause: io::Error,
    upstream: bool,
}

pub(crate) struct RelaySettings {
    pub(crate) buffer: usize,
    pub(crate) idle: Duration,
    pub(crate) deadline: Instant,
    pub(crate) rates: [u32; 2],
}

pub(crate) async fn relay(
    client: impl crate::ClientIo,
    upstream: impl crate::ClientIo,
    settings: RelaySettings,
    preread: Vec<u8>,
    counts: Option<&mut TransferCounts>,
) -> std::result::Result<(), RelayError> {
    let RelaySettings {
        buffer,
        idle,
        deadline,
        rates: [upload, download],
    } = settings;
    let (uploaded, downloaded) = counts.map_or((None, None), |counts| {
        (Some(&mut counts.uploaded), Some(&mut counts.downloaded))
    });
    let epoch = Instant::now();
    let last = AtomicU64::new(0);
    let upstream_error = AtomicBool::new(false);
    let mut client = Progress {
        io: client,
        preread: Cursor::new(preread),
        rate: WriteRate::new(download, epoch),
        written: downloaded,
        epoch,
        last: &last,
        upstream_error: None,
    };
    let mut upstream = Progress {
        io: upstream,
        preread: Cursor::new(Vec::new()),
        rate: WriteRate::new(upload, epoch),
        written: uploaded,
        epoch,
        last: &last,
        upstream_error: Some(&upstream_error),
    };
    let expired = async {
        loop {
            let recently = epoch + Duration::from_micros(last.load(Ordering::Relaxed)) + idle;
            tokio::time::sleep_until(recently.min(deadline)).await;
            if Instant::now() >= deadline
                || recently == epoch + Duration::from_micros(last.load(Ordering::Relaxed)) + idle
            {
                break;
            }
        }
    };
    let result = tokio::select! {
        biased;
        _ = expired => Err(io::Error::new(io::ErrorKind::TimedOut, "stream deadline")),
        result = aio::copy_bidirectional_with_sizes(&mut client, &mut upstream, buffer, buffer) => result.map(|_| ())
    };
    result.map_err(|cause| RelayError {
        cause,
        upstream: upstream_error.load(Ordering::Relaxed),
    })
}
