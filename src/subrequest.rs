//! Request-local child accounting. The parent transport and request permit are shared.
use crate::body::ProxyBody;
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::{header::HeaderMap, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) type Job =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Observed, Failure>> + Send>>;

const MAX_CHILDREN: usize = 8;
const MAX_DEPTH: u8 = 3;
const MAX_CAPTURE: usize = 128 * 1024;

pub(crate) const CAPTURE_POOL_BYTES: usize = 4 * 1024 * 1024;

pub(crate) struct Capture {
    bytes: BytesMut,
    limit: usize,
    permit: OwnedSemaphorePermit,
}

impl Capture {
    pub(crate) fn reserve(pool: &Arc<Semaphore>, limit: usize) -> Result<Self, Failure> {
        if limit > MAX_CAPTURE {
            return Err(Failure::Capacity);
        }
        let permit = pool
            .clone()
            .try_acquire_many_owned(limit as u32)
            .map_err(|_| Failure::Capacity)?;
        Ok(Self {
            bytes: BytesMut::new(),
            limit,
            permit,
        })
    }

    pub(crate) fn append(&mut self, data: &Bytes) -> Result<(), Failure> {
        if data.len() > self.limit - self.bytes.len() {
            return Err(Failure::Capacity);
        }
        if !data.is_empty() && self.bytes.capacity() == 0 {
            self.bytes = BytesMut::with_capacity(self.limit);
        }
        self.bytes.extend_from_slice(data);
        Ok(())
    }

    pub(crate) fn finish(self) -> Bytes {
        struct Owner(Bytes, #[allow(dead_code)] OwnedSemaphorePermit);
        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        if self.bytes.is_empty() {
            Bytes::new()
        } else {
            Bytes::from_owner(Owner(self.bytes.freeze(), self.permit))
        }
    }
}

#[derive(Default)]
struct Tree {
    started: AtomicUsize,
    captured: AtomicUsize,
}

#[derive(Clone)]
pub(crate) struct Scope {
    tree: Arc<Tree>,
    depth: u8,
}

impl Scope {
    pub(crate) fn is_child(&self) -> bool {
        self.depth != 0
    }

    pub(crate) fn root() -> Self {
        Self {
            tree: Arc::new(Tree::default()),
            depth: 0,
        }
    }

    pub(crate) fn begin(&self) -> Option<(Self, usize)> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        let sequence = self
            .tree
            .started
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                (value < MAX_CHILDREN).then_some(value + 1)
            })
            .ok()?
            + 1;
        Some((
            Self {
                tree: self.tree.clone(),
                depth: self.depth + 1,
            },
            sequence,
        ))
    }

    fn charge(&self, bytes: usize) -> Result<(), Failure> {
        self.tree
            .captured
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes)
                    .filter(|value| *value <= MAX_CAPTURE)
            })
            .map(|_| ())
            .map_err(|_| Failure::Capacity)
    }
}

pub(crate) struct Observed {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) upstream: Option<Upstream>,
    pub(crate) body: Bytes,
}

#[derive(Clone)]
pub(crate) struct Upstream {
    pub(crate) address: String,
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Failure {
    Capacity,
    Deadline,
    Body,
}

#[derive(Default)]
pub(crate) struct Background(Mutex<Option<tokio::task::JoinSet<()>>>);

impl Background {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(Some(tokio::task::JoinSet::new())))
    }

    pub(crate) fn offer(&self, job: Job) {
        let mut background = self.0.lock().unwrap();
        let Some(tasks) = background.as_mut() else {
            return;
        };
        while tasks.try_join_next().is_some() {}
        if tasks.len() < 16 {
            tasks.spawn(async move {
                let _ = job.await;
            });
        }
    }

    pub(crate) fn close(&self) {
        self.0.lock().unwrap().take();
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "MirrorSpec", into = "MirrorSpec")]
pub(crate) struct Mirror {
    spec: MirrorSpec,
    pub(crate) forwarded: Box<[hyper::header::HeaderName]>,
    pub(crate) body_buffer: Option<crate::upstream_buffer::Buffer>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MirrorSpec {
    targets: Vec<crate::execution::Destination>,
    #[serde(default)]
    forward_headers: Vec<String>,
    #[serde(default)]
    request_body_max_bytes: Option<u64>,
}

impl TryFrom<MirrorSpec> for Mirror {
    type Error = anyhow::Error;

    fn try_from(spec: MirrorSpec) -> anyhow::Result<Self> {
        anyhow::ensure!(
            (1..=4).contains(&spec.targets.len())
                && spec
                    .targets
                    .iter()
                    .all(|target| matches!(target, crate::execution::Destination::Path(_))),
            "mirror requires one to four internal URI targets"
        );
        let forwarded = crate::authentication::forwarded_headers(&spec.forward_headers)?;
        let body_buffer = spec
            .request_body_max_bytes
            .map(|max_bytes| {
                crate::upstream_buffer::Buffering::Buffered {
                    max_bytes,
                    memory_threshold: max_bytes,
                }
                .compile(65_536)
            })
            .transpose()?
            .flatten();
        Ok(Self {
            spec,
            forwarded,
            body_buffer,
        })
    }
}

impl From<Mirror> for MirrorSpec {
    fn from(mirror: Mirror) -> Self {
        mirror.spec
    }
}

impl Mirror {
    pub(crate) fn body_limit(&self) -> Option<u64> {
        self.spec.request_body_max_bytes
    }

    pub(crate) fn targets(&self) -> impl Iterator<Item = &hyper::http::uri::PathAndQuery> {
        self.spec.targets.iter().map(|target| match target {
            crate::execution::Destination::Path(path) => path,
            _ => unreachable!(),
        })
    }
}

pub(crate) async fn observe(
    response: Response<ProxyBody>,
    capture: Option<Capture>,
    scope: &Scope,
) -> Result<Observed, Failure> {
    let (mut parts, mut body) = response.into_parts();
    let mut bytes = Bytes::new();
    if let Some(mut capture) = capture {
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(|_| Failure::Body)?.into_data() {
                scope.charge(data.len())?;
                capture.append(&data)?;
            }
        }
        bytes = capture.finish();
    }
    Ok(Observed {
        status: parts.status,
        headers: parts.headers,
        upstream: parts.extensions.remove::<Upstream>(),
        body: bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn children_share_fanout_and_nesting_limits() {
        let root = Scope::root();
        let (child, first) = root.begin().unwrap();
        let (grandchild, second) = child.begin().unwrap();
        let (last, third) = grandchild.begin().unwrap();
        assert_eq!((first, second, third), (1, 2, 3));
        assert!(last.begin().is_none());
        for sequence in 4..=MAX_CHILDREN {
            assert_eq!(root.begin().unwrap().1, sequence);
        }
        assert!(child.begin().is_none());
    }

    #[test]
    fn retained_capture_holds_capacity_until_last_downstream_clone() {
        let pool = Arc::new(Semaphore::new(8));
        let mut capture = Capture::reserve(&pool, 8).unwrap();
        capture.append(&Bytes::from_static(b"abc")).unwrap();
        let bytes = capture.finish();
        let downstream = bytes.clone();
        drop(bytes);
        assert!(matches!(Capture::reserve(&pool, 1), Err(Failure::Capacity)));
        drop(downstream);
        assert_eq!(pool.available_permits(), 8);
    }

    #[tokio::test]
    async fn capture_is_bounded_across_siblings() {
        let root = Scope::root();
        let pool = Arc::new(Semaphore::new(MAX_CAPTURE));
        let (first, _) = root.begin().unwrap();
        let response = Response::new(crate::body::full(vec![0; MAX_CAPTURE]));
        assert_eq!(
            observe(
                response,
                Some(Capture::reserve(&pool, MAX_CAPTURE).unwrap()),
                &first
            )
            .await
            .unwrap()
            .body
            .len(),
            MAX_CAPTURE
        );
        let (next, _) = root.begin().unwrap();
        let response = Response::new(crate::body::full("overflow"));
        assert!(matches!(
            observe(
                response,
                Some(Capture::reserve(&pool, MAX_CAPTURE).unwrap()),
                &next
            )
            .await,
            Err(Failure::Capacity)
        ));
    }
}
