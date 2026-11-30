//! Single-threaded closed-loop HTTP/1.1 client restricted to the local benchmark fixtures.
use anyhow::{anyhow, ensure, Result};
use bytes::Bytes;
use futures_util::future::join_all;
use http_body_util::{BodyExt, Empty};
use hyper::{client::conn::http1, Request, StatusCode, Version};
use hyper_util::rt::TokioIo;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, RootCertStore,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashSet},
    io::{BufRead, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

const BODY: [u8; 1024] = [b'Z'; 1024];
const SHA: &str = "e8fb68ce4d4d002dba40c0a459d96807c96ded1c2fdefae3f56f8a0c06a4fecf";
const ID_LIMIT: usize = 2_000_000;
type Sender = http1::SendRequest<Empty<Bytes>>;
struct Socket {
    sender: Sender,
    index: usize,
    port: u16,
}

fn clock(id: libc::clockid_t) -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // clock_gettime initializes both fields of this local timespec on success.
    assert_eq!(unsafe { libc::clock_gettime(id, &mut t) }, 0);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}
fn now() -> u64 {
    clock(libc::CLOCK_MONOTONIC)
}
fn config() -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter("/lab/pem/ca.pem")? {
        roots.add(cert?)?;
    }
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let mut tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(TlsConnector::from(Arc::new(tls)))
}
async fn attach<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(s: T) -> Result<Sender> {
    let (sender, driver) = http1::handshake(TokioIo::new(s)).await?;
    tokio::spawn(driver);
    Ok(sender)
}
async fn connect(index: usize, tls: Option<&TlsConnector>, name: &str) -> Result<Socket> {
    let s = TcpStream::connect(("127.0.0.1", if tls.is_some() { 18443 } else { 18000 })).await?;
    s.set_nodelay(true)?;
    let port = s.local_addr()?.port();
    let sender = if let Some(tls) = tls {
        let c = tls
            .connect(ServerName::try_from(name.to_owned())?, s)
            .await?;
        let sess = c.get_ref().1;
        ensure!(
            sess.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
                && sess.negotiated_cipher_suite().map(|s| s.suite())
                    == Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
                && sess.alpn_protocol().is_none_or(|v| v == b"http/1.1"),
            "TLS contract"
        );
        attach(c).await?
    } else {
        attach(s).await?
    };
    Ok(Socket {
        sender,
        index,
        port,
    })
}
async fn request(s: &mut Socket, tls: bool) -> Result<Option<Uuid>> {
    let req = Request::get("/blob?bytes=1024")
        .header("host", "localhost:18443")
        .header("connection", "keep-alive")
        .body(Empty::new())?;
    let r = s.sender.send_request(req).await?;
    ensure!(r.version() == Version::HTTP_11, "HTTP version");
    ensure!(r.status() == StatusCode::OK, "HTTP {}", r.status().as_u16());
    ensure!(
        r.headers()
            .get("content-length")
            .and_then(|s| s.to_str().ok())
            == Some("1024"),
        "length"
    );
    let id = if tls {
        let s = r
            .headers()
            .get("x-request-id")
            .ok_or_else(|| anyhow!("missing ID"))?
            .to_str()?;
        ensure!(matches!(s.len(), 32 | 36), "ID length");
        Some(Uuid::parse_str(s)?)
    } else {
        None
    };
    let mut body = r.into_body();
    let mut offset = 0;
    while let Some(frame) = body.frame().await {
        let f = frame?;
        let bytes = f.data_ref().ok_or_else(|| anyhow!("unexpected trailers"))?;
        ensure!(
            BODY.get(offset..offset + bytes.len()) == Some(bytes.as_ref()),
            "body bytes"
        );
        offset += bytes.len();
    }
    ensure!(offset == BODY.len(), "truncated body");
    Ok(id)
}
struct Phase {
    attempted: u64,
    correct: u64,
    active: usize,
    peak: usize,
    bins: Vec<u64>,
    sockets: Vec<u64>,
    hist: Vec<u64>,
    errors: BTreeMap<String, u64>,
    samples: Vec<Value>,
    last: u64,
}
impl Phase {
    fn new(n: usize, seconds: usize) -> Self {
        Self {
            attempted: 0,
            correct: 0,
            active: 0,
            peak: 0,
            bins: vec![0; seconds],
            sockets: vec![0; n],
            hist: vec![0; 100002],
            errors: BTreeMap::new(),
            samples: vec![],
            last: 0,
        }
    }
}
async fn phase(
    lanes: &mut [Vec<Socket>],
    tls: bool,
    ids: &RefCell<HashSet<Uuid>>,
    n: usize,
    seconds: usize,
) -> Value {
    let p = RefCell::new(Phase::new(n, seconds));
    let cpu = clock(libc::CLOCK_THREAD_CPUTIME_ID);
    let start = now();
    let stop = start + seconds as u64 * 1_000_000_000;
    let p_ref = &p;
    join_all(lanes.iter_mut().map(|lane| async move {
        let mut turn = 0;
        loop {
            let begin = now();
            if begin >= stop {
                break;
            }
            let index = turn % lane.len();
            let s = &mut lane[index];
            turn += 1;
            let seq = {
                let mut v = p_ref.borrow_mut();
                v.attempted += 1;
                v.active += 1;
                v.peak = v.peak.max(v.active);
                v.sockets[s.index] += 1;
                v.attempted
            };
            let result = timeout(Duration::from_secs(3), request(s, tls)).await;
            let end = now();
            let mut v = p_ref.borrow_mut();
            v.active -= 1;
            v.last = v.last.max(end);
            let checked = match result {
                Ok(Ok(Some(id))) => {
                    let mut seen = ids.borrow_mut();
                    if seen.len() >= ID_LIMIT {
                        Err(anyhow!("ID capacity"))
                    } else if !seen.insert(id) {
                        Err(anyhow!("duplicate ID"))
                    } else {
                        Ok(())
                    }
                }
                Ok(Ok(None)) => Ok(()),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(anyhow!("request timeout")),
            };
            if let Err(err) = checked {
                *v.errors.entry(err.to_string()).or_default() += 1;
                break; // keep the failure and close this lane; never replace its lost requests
            }
            v.correct += 1;
            let us = (end - begin).div_ceil(1000);
            v.hist[us.min(100001) as usize] += 1;
            if end < stop {
                v.bins[((end - start) / 1_000_000_000) as usize] += 1;
            }
            if (seq <= 4 || seq % 4096 == 0) && v.samples.len() < 1024 {
                v.samples
                    .push(json!([seq, s.index, begin - start, end - start]));
            }
        }
    }))
    .await;
    let end = now();
    let cpu_ns = clock(libc::CLOCK_THREAD_CPUTIME_ID) - cpu;
    let v = p.into_inner();
    let hist: Vec<_> = v
        .hist
        .iter()
        .enumerate()
        .filter(|(_, x)| **x != 0)
        .collect();
    json!({"start":start,"elapsed_ns":end-start,"last_reply":v.last,"thread_cpu_ns":cpu_ns,
       "attempted":v.attempted,"correct":v.correct,"errors":v.errors,"peak":v.peak,"bins":v.bins,"sockets":v.sockets,
       "hist_us":hist,"samples":v.samples,"active_end":v.active})
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let a: Vec<_> = std::env::args().collect();
    let folder = Path::new(&a[1]);
    let tls = a[2] != "direct";
    let n = a[3].parse::<usize>()?;
    let k = a[7].parse::<usize>()?;
    ensure!(matches!(n, 1 | 40 | 100) && (1..=n).contains(&k) && a[4] == "1024" && a[6] == "6");
    ensure!(format!("{:x}", Sha256::digest(BODY)) == SHA);
    let ctx = if tls { Some(config()?) } else { None };
    let mut lanes: Vec<Vec<Socket>> = (0..k).map(|_| vec![]).collect();
    let mut ports = vec![];
    for i in 0..n {
        let s = timeout(
            Duration::from_secs(3),
            connect(
                i,
                ctx.as_ref(),
                a.get(8).map_or("localhost", String::as_str),
            ),
        )
        .await??;
        ports.push(s.port);
        lanes[i % k].push(s);
    }
    if n == 1 {
        let mut ids = HashSet::new();
        for _ in 0..2 {
            let id = request(&mut lanes[0][0], tls)
                .await?
                .ok_or_else(|| anyhow!("smoke requires ID"))?;
            ensure!(ids.insert(id), "duplicate ID");
        }
        println!(
            "{}",
            json!({"verified":2,"ids":ids.len(),"ports":ports,"body_sha256":SHA})
        );
        return Ok(());
    }
    let ids = RefCell::new(HashSet::new());
    let mut output = BTreeMap::new();
    for (label, barrier, duration) in [("warm", "warm", 2), ("measured", "end", 6)] {
        let v = phase(&mut lanes, tls, &ids, n, duration).await;
        println!(
            "{}",
            json!({"phase":barrier,"ports":ports,"start":v["start"],"last_reply":v["last_reply"],"emitted":v["attempted"],"successful":v["correct"]})
        );
        std::io::stdout().flush()?;
        ensure!(
            std::io::stdin()
                .lock()
                .lines()
                .next()
                .transpose()?
                .as_deref()
                == Some("GO"),
            "barrier closed"
        );
        output.insert(label, v);
    }
    std::fs::write(folder.join("aggregates.json"), serde_json::to_vec(&output)?)?;
    Ok(())
}
