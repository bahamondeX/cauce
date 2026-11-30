//! Restricted HTTP/1.1 GET origin for the offline Colima fixture.
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::{Arc, Mutex},
    time::SystemTime,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::{timeout, Duration},
};

#[derive(Default)]
struct Stats {
    run: String,
    next: u64,
    open: BTreeSet<u64>,
    seen: BTreeMap<u64, u64>,
    warm: BTreeSet<u64>,
    requests: u64,
    reused: u64,
    created: u64,
    peak: usize,
    active: usize,
    peak_active: usize,
}

impl Stats {
    fn open(&mut self) -> u64 {
        self.next += 1;
        self.open.insert(self.next);
        self.created += 1;
        self.peak = self.peak.max(self.open.len());
        self.next
    }
    fn begin(&mut self, id: u64) {
        let count = self.seen.entry(id).or_default();
        if *count != 0 || self.warm.contains(&id) {
            self.reused += 1;
        }
        *count += 1;
        self.requests += 1;
        self.active += 1;
        self.peak_active = self.peak_active.max(self.active);
    }
    fn reset(&mut self, name: &str) {
        self.run = name.to_owned();
        self.seen.clear();
        self.warm = self.open.clone();
        self.created = 0;
        self.requests = 0;
        self.reused = 0;
        self.peak = self.open.len();
        self.peak_active = 0;
    }
    fn snapshot(&self) -> Vec<u8> {
        json!({"run_id":self.run,"requests":self.requests,"active":self.active,
            "peak_active":self.peak_active,"new_connections":self.created,"reused_requests":self.reused,
            "connections":self.open.len(),"peak_connections":self.peak,"identities":self.seen,
            "warm_connections":self.warm,"tls_handshakes":0,"tls_full_handshakes":0,"tls_resumed_handshakes":0}).to_string().into_bytes()
    }
}

type Shared = Arc<Mutex<Stats>>;
static BODY: [u8; 16384] = [b'Z'; 16384];

struct Request {
    path: String,
    close: bool,
}

async fn read_request(reader: &mut BufReader<TcpStream>) -> io::Result<Option<Request>> {
    let mut line = String::new();
    let mut budget = 16384;
    let mut path = None;
    let mut close = false;
    for _ in 0..64 {
        line.clear();
        let n = (&mut *reader)
            .take(budget as u64)
            .read_line(&mut line)
            .await?;
        if n == 0 && path.is_none() {
            return Ok(None);
        }
        if n == 0 || n >= budget || !line.ends_with("\r\n") {
            break;
        }
        budget -= n;
        let field = line.trim_end_matches("\r\n");
        if path.is_none() {
            let words: Vec<_> = field.split(' ').collect();
            if words.len() != 3 || words[0] != "GET" || words[2] != "HTTP/1.1" {
                break;
            }
            path = Some(words[1].to_owned());
        } else if field.is_empty() {
            return Ok(Some(Request {
                path: path.unwrap(),
                close,
            }));
        } else if let Some((key, value)) = field.split_once(':') {
            if key.eq_ignore_ascii_case("connection") {
                close = value.trim().eq_ignore_ascii_case("close");
            }
            if key.eq_ignore_ascii_case("transfer-encoding")
                || (key.eq_ignore_ascii_case("content-length") && value.trim() != "0")
            {
                break;
            }
        } else {
            break;
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "unsupported fixture request",
    ))
}

async fn reply(
    socket: &mut TcpStream,
    code: &str,
    kind: &str,
    body: &[u8],
    close: bool,
) -> io::Result<()> {
    let connection = if close {
        "Connection: close\r\n"
    } else {
        "Connection: keep-alive\r\nKeep-Alive: timeout=15\r\n"
    };
    let header=format!("HTTP/1.1 {code}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nDate: {}\r\n{connection}\r\n",body.len(),httpdate::fmt_http_date(SystemTime::now()));
    socket.write_all(header.as_bytes()).await?;
    socket.write_all(body).await
}

async fn serve(socket: TcpStream, id: Option<u64>, stats: &Shared) -> io::Result<()> {
    socket.set_nodelay(true)?;
    let mut reader = BufReader::new(socket);
    while let Some(req) = timeout(Duration::from_secs(15), read_request(&mut reader)).await?? {
        let stream = reader.get_mut();
        if let Some(id) = id {
            let length = match req.path.as_str() {
                "/blob?bytes=1024" => 1024,
                "/blob?bytes=16384" => 16384,
                _ => {
                    reply(stream, "404 Not Found", "text/plain", b"fixture path", true).await?;
                    break;
                }
            };
            stats.lock().unwrap().begin(id);
            let result = timeout(
                Duration::from_secs(5),
                reply(
                    stream,
                    "200 OK",
                    "application/octet-stream",
                    &BODY[..length],
                    req.close,
                ),
            )
            .await;
            stats.lock().unwrap().active -= 1;
            result??;
        } else {
            let (code, kind, body) = {
                let mut s = stats.lock().unwrap();
                if req.path == "/" {
                    ("200 OK", "application/json", s.snapshot())
                } else if let Some(run) = req.path.strip_prefix("/reset?run=") {
                    if s.active == 0
                        && !run.is_empty()
                        && run.len() <= 64
                        && run.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        s.reset(run);
                        ("200 OK", "text/plain", b"ok".to_vec())
                    } else {
                        ("409 Conflict", "text/plain", b"busy or invalid".to_vec())
                    }
                } else {
                    ("404 Not Found", "text/plain", vec![])
                }
            };
            reply(stream, code, kind, &body, req.close).await?;
        }
        if req.close {
            break;
        }
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let data = TcpListener::bind("127.0.0.1:18000").await?;
    let admin = TcpListener::bind("127.0.0.1:18001").await?;
    let stats = Arc::new(Mutex::new(Stats {
        run: "startup".into(),
        ..Default::default()
    }));
    let data_limit = Arc::new(Semaphore::new(256));
    let admin_limit = Arc::new(Semaphore::new(4));
    let mut tasks = JoinSet::new();
    println!("rust-origin listeners ready");
    loop {
        let (socket, is_data) = tokio::select! {
            _=term.recv()=>break,
            _=tasks.join_next(),if !tasks.is_empty()=>continue,
            c=data.accept()=>(c?.0,true),
            c=admin.accept()=>(c?.0,false),
        };
        let limit = if is_data { &data_limit } else { &admin_limit };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let s = stats.clone();
        let id = is_data.then(|| s.lock().unwrap().open());
        tasks.spawn(async move {
            let _permit = permit;
            let _ = serve(socket, id, &s).await;
            if let Some(id) = id {
                s.lock().unwrap().open.remove(&id);
            }
        });
    }
    tasks.shutdown().await;
    Ok(())
}
