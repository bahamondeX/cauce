//! Opt-in bounded buffering shared by the transport adapters.
mod progressive;
pub(crate) use progressive::{Progressive, ProgressiveBody};

use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Body, Frame};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Write},
    os::unix::fs::FileExt,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{timeout_at, Instant},
};

const CHUNK: usize = 16 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Storage {
    pub directory: PathBuf,
    #[serde(deserialize_with = "crate::config::bytes")]
    pub memory_bytes: u64,
    #[serde(deserialize_with = "crate::config::bytes")]
    pub disk_bytes: u64,
}

impl Storage {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.directory.is_absolute()
                && self.directory.is_dir()
                && self.memory_bytes <= 1024 * 1024 * 1024
                && self.disk_bytes <= 2 * 1024 * 1024 * 1024,
            "invalid upstream spool directory or process quota"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Buffering {
    Streaming,
    Buffered {
        #[serde(deserialize_with = "crate::config::bytes")]
        max_bytes: u64,
        #[serde(deserialize_with = "crate::config::bytes")]
        memory_threshold: u64,
    },
    Progressive {
        #[serde(deserialize_with = "crate::config::bytes")]
        memory_bytes: u64,
        #[serde(
            default = "default_progressive_segment",
            deserialize_with = "crate::config::bytes",
            skip_serializing_if = "is_default_progressive_segment"
        )]
        segment_bytes: u64,
        #[serde(
            default,
            deserialize_with = "optional_size",
            skip_serializing_if = "Option::is_none"
        )]
        disk_write_bytes: Option<u64>,
        #[serde(deserialize_with = "crate::config::bytes")]
        disk_bytes: u64,
    },
}

fn optional_size<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct Size(#[serde(deserialize_with = "crate::config::bytes")] u64);

    Option::<Size>::deserialize(input).map(|size| size.map(|size| size.0))
}

fn default_progressive_segment() -> u64 {
    CHUNK as u64
}

fn is_default_progressive_segment(value: &u64) -> bool {
    *value == default_progressive_segment()
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum ResponseBuffer {
    Capture(Buffer),
    Progressive(Progressive),
}

impl ResponseBuffer {
    pub(crate) fn validate_storage(self, storage: Option<&Storage>) -> anyhow::Result<()> {
        match self {
            Self::Capture(buffer) => buffer.validate_storage(storage),
            Self::Progressive(progressive) => progressive.validate_storage(storage),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Buffer {
    limit: u64,
    memory: u64,
}

impl Buffering {
    pub(crate) fn compile_response(self, limit: u64) -> anyhow::Result<Option<ResponseBuffer>> {
        match self {
            Self::Progressive {
                memory_bytes,
                segment_bytes,
                disk_bytes,
                disk_write_bytes,
            } => Ok(Some(ResponseBuffer::Progressive(Progressive::compile(
                memory_bytes,
                segment_bytes,
                disk_bytes,
                disk_write_bytes,
                limit,
            )?))),
            mode => Ok(mode.compile(limit)?.map(ResponseBuffer::Capture)),
        }
    }

    pub(crate) fn compile(self, limit: u64) -> anyhow::Result<Option<Buffer>> {
        match self {
            Self::Streaming => Ok(None),
            Self::Progressive { .. } => anyhow::bail!("progressive buffering is response-only"),
            Self::Buffered {
                max_bytes,
                memory_threshold,
            } => {
                anyhow::ensure!(
                    (1..=limit.min(256 * 1024 * 1024)).contains(&max_bytes)
                        && memory_threshold <= max_bytes,
                    "invalid upstream buffer size"
                );
                Ok(Some(Buffer {
                    limit: max_bytes,
                    memory: memory_threshold,
                }))
            }
        }
    }
}

impl Buffer {
    pub(crate) fn validate_storage(self, storage: Option<&Storage>) -> anyhow::Result<()> {
        let (memory, disk) =
            storage.map_or((128 * 1024 * 1024, 0), |s| (s.memory_bytes, s.disk_bytes));
        anyhow::ensure!(
            self.memory <= memory && (self.limit == self.memory || self.limit <= disk),
            "upstream buffering requires sufficient process memory and spool quota"
        );
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct Quotas {
    memory: Arc<Semaphore>,
    disk: Arc<Semaphore>,
    directory: Option<Arc<PathBuf>>,
    operations: Arc<Semaphore>,
    files: Arc<Semaphore>,
    read_pages: Arc<Semaphore>,
}

impl Quotas {
    pub(crate) fn reserve_memory(&self, bytes: u32) -> Option<OwnedSemaphorePermit> {
        self.memory.clone().try_acquire_many_owned(bytes).ok()
    }

    pub(crate) fn new(storage: Option<&Storage>) -> Self {
        let (memory, disk, directory) = storage.map_or((128 * 1024 * 1024, 0, None), |s| {
            (
                s.memory_bytes as usize,
                s.disk_bytes as usize,
                Some(Arc::new(s.directory.clone())),
            )
        });
        Self {
            memory: Arc::new(Semaphore::new(memory)),
            disk: Arc::new(Semaphore::new(disk)),
            directory,
            operations: Arc::new(Semaphore::new(32)),
            files: Arc::new(Semaphore::new(128)),
            read_pages: Arc::new(Semaphore::new(128)),
        }
    }
    async fn storage<T: Send + 'static>(
        &self,
        deadline: Instant,
        action: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let slot = timeout_at(deadline, self.operations.clone().acquire_owned())
            .await?
            .map_err(io::Error::other)?;
        timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || {
                let _slot = slot;
                action()
            }),
        )
        .await?
        .map_err(io::Error::other)?
    }

    async fn open_spill(&self, upper_bound: u64, deadline: Instant) -> io::Result<Option<Disk>> {
        let Some(dir) = self.directory.clone() else {
            return Ok(None);
        };
        let Ok(permit) = self.disk.clone().try_acquire_many_owned(upper_bound as u32) else {
            return Ok(None);
        };
        let Ok(file_slot) = self.files.clone().try_acquire_owned() else {
            return Ok(None);
        };
        self.storage(deadline, move || {
            let file = tempfile::tempfile_in(dir.as_path())?;
            Ok(Some(Disk {
                file,
                _permit: permit,
                _file_slot: file_slot,
            }))
        })
        .await
    }

    async fn load(
        &self,
        disk: Arc<Disk>,
        offset: u64,
        count: usize,
        deadline: Instant,
    ) -> io::Result<Bytes> {
        let page = timeout_at(deadline, self.read_pages.clone().acquire_owned())
            .await?
            .map_err(io::Error::other)?;
        self.storage(deadline, move || {
            let mut data = vec![0; count];
            disk.file.read_exact_at(&mut data, offset)?;
            Ok(Bytes::from_owner(ChargedBytes {
                data,
                _permit: page,
            }))
        })
        .await
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Error {
    Limit,
    Capacity,
    Timeout,
    Framing,
    Storage,
}

struct ChargedBytes<T> {
    data: T,
    _permit: OwnedSemaphorePermit,
}

impl<T: AsRef<[u8]>> AsRef<[u8]> for ChargedBytes<T> {
    fn as_ref(&self) -> &[u8] {
        self.data.as_ref()
    }
}

struct Disk {
    file: File,
    _permit: OwnedSemaphorePermit,
    _file_slot: OwnedSemaphorePermit,
}

enum Retained {
    Memory(Bytes),
    Disk(Arc<Disk>),
}

pub(crate) struct Replay {
    store: Retained,
    pub len: u64,
}

impl Replay {
    pub(crate) fn memory_bytes(&self) -> Option<Bytes> {
        match &self.store {
            Retained::Memory(data) => Some(data.clone()),
            Retained::Disk(_) => None,
        }
    }

    pub(crate) async fn capture<B>(
        body: &mut B,
        expected: Option<u64>,
        buffer: Buffer,
        quotas: &Quotas,
        idle: Duration,
        deadline: Instant,
    ) -> Result<Self, Error>
    where
        B: Body<Data = Bytes> + Unpin,
    {
        if expected.is_some_and(|n| n > buffer.limit) {
            return Err(Error::Limit);
        }
        let cap = expected.unwrap_or(buffer.limit);
        let memory_cap = buffer.memory.min(cap);
        let direct_disk = expected.is_some_and(|length| length > buffer.memory);
        let mut memory = if direct_disk {
            None
        } else {
            Some(
                quotas
                    .memory
                    .clone()
                    .try_acquire_many_owned(memory_cap as u32)
                    .map_err(|_| Error::Capacity)?,
            )
        };
        let mut bytes = BytesMut::new();
        let mut disk = None;
        let mut total = 0;
        while let Some(frame) = timeout_at(deadline.min(Instant::now() + idle), body.frame())
            .await
            .map_err(|_| Error::Timeout)?
        {
            let part = frame
                .map_err(|_| Error::Framing)?
                .into_data()
                .map_err(|_| Error::Framing)?;
            if part.is_empty() {
                continue;
            }
            total += part.len() as u64;
            if total > buffer.limit {
                return Err(Error::Limit);
            }
            if expected.is_some_and(|n| n < total) {
                return Err(Error::Framing);
            }
            if let Some(previous) = disk.take() {
                disk = Some(
                    quotas
                        .storage(deadline, move || {
                            let mut disk: Disk = previous;
                            disk.file.write_all(&part)?;
                            Ok(disk)
                        })
                        .await
                        .map_err(storage_error)?,
                );
            } else if direct_disk || total > memory_cap {
                let Some(opened) = quotas
                    .open_spill(cap, deadline)
                    .await
                    .map_err(storage_error)?
                else {
                    return Err(Error::Capacity);
                };
                let prefix = std::mem::take(&mut bytes);
                let held = memory.take();
                disk = Some(
                    quotas
                        .storage(deadline, move || {
                            let mut opened = opened;
                            opened.file.write_all(&prefix)?;
                            drop((prefix, held));
                            opened.file.write_all(&part)?;
                            Ok(opened)
                        })
                        .await
                        .map_err(storage_error)?,
                );
            } else {
                if bytes.capacity() == 0 {
                    bytes = BytesMut::with_capacity(memory_cap as usize);
                }
                bytes.extend_from_slice(&part);
            }
        }
        if expected.is_some_and(|n| n != total) {
            return Err(Error::Framing);
        }
        let store = if let Some(disk) = disk {
            Retained::Disk(Arc::new(disk))
        } else {
            let permit = memory.ok_or(Error::Framing)?;
            Retained::Memory(Bytes::from_owner(ChargedBytes {
                data: bytes.freeze(),
                _permit: permit,
            }))
        };
        Ok(Self { store, len: total })
    }

    pub(crate) fn body(&self, quotas: &Quotas, deadline: Instant) -> ReplayBody {
        match &self.store {
            Retained::Memory(bytes) => ReplayBody::Memory(bytes.clone()),
            Retained::Disk(file) => {
                let quotas = quotas.clone();
                let frames = futures_util::stream::try_unfold(
                    (file.clone(), 0, self.len),
                    move |(file, offset, len)| {
                        let quotas = quotas.clone();
                        async move {
                            if offset == len {
                                return Ok(None);
                            }
                            let count = (len - offset).min(CHUNK as u64) as usize;
                            let data = quotas.load(file.clone(), offset, count, deadline).await?;
                            Ok(Some((
                                Frame::data(data),
                                (file, offset + count as u64, len),
                            )))
                        }
                    },
                );
                ReplayBody::Disk(StreamBody::new(frames).boxed_unsync())
            }
        }
    }
}

pub(crate) enum ReplayBody {
    Memory(Bytes),
    Disk(ProgressiveBody),
}

impl Body for ReplayBody {
    type Data = Bytes;
    type Error = io::Error;

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Memory(bytes) => bytes.is_empty(),
            Self::Disk(body) => body.is_end_stream(),
        }
    }

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.get_mut() {
            Self::Memory(bytes) => {
                let frame = (!bytes.is_empty())
                    .then(|| Ok(Frame::data(bytes.split_to(bytes.len().min(CHUNK)))));
                std::task::Poll::Ready(frame)
            }
            Self::Disk(body) => std::pin::Pin::new(body).poll_frame(cx),
        }
    }
}

fn storage_error(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::TimedOut {
        Error::Timeout
    } else {
        Error::Storage
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_storage_holds_operation_file_and_disk_until_syscall_returns() {
        let directory = tempfile::tempdir_in("work").unwrap();
        let quotas = Quotas::new(Some(&Storage {
            directory: directory.path().to_owned(),
            memory_bytes: 0,
            disk_bytes: CHUNK as u64,
        }));
        let deadline = Instant::now() + Duration::from_secs(5);
        let disk = quotas
            .open_spill(CHUNK as u64, deadline)
            .await
            .unwrap()
            .unwrap();
        let (entered, started) = tokio::sync::oneshot::channel();
        let (unblock, blocked) = std::sync::mpsc::channel();
        let owner = quotas.clone();
        let waiter = tokio::spawn(async move {
            owner
                .storage(deadline, move || {
                    let _ = entered.send(());
                    blocked
                        .recv_timeout(Duration::from_secs(3))
                        .map_err(io::Error::other)?;
                    drop(disk);
                    Ok(())
                })
                .await
        });
        started.await.unwrap();
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert_eq!(quotas.operations.available_permits(), 31);
        assert_eq!(quotas.files.available_permits(), 127);
        assert_eq!(quotas.disk.available_permits(), 0);
        for _ in 0..32 {
            assert!(quotas
                .open_spill(CHUNK as u64, deadline)
                .await
                .unwrap()
                .is_none());
        }
        unblock.send(()).unwrap();
        timeout_at(deadline, async {
            while quotas.operations.available_permits() != 32 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(quotas.files.available_permits(), 128);
        assert_eq!(quotas.disk.available_permits(), CHUNK);
        assert!(directory.path().read_dir().unwrap().next().is_none());
    }

    #[tokio::test]
    async fn delivered_memory_stays_charged_after_replay_is_dropped() {
        let quotas = Quotas::new(None);
        let available = quotas.memory.available_permits();
        let deadline = Instant::now() + Duration::from_secs(2);
        let replay = Replay::capture(
            &mut http_body_util::Full::new(Bytes::from_static(b"abc")),
            Some(3),
            Buffer {
                limit: 3,
                memory: 3,
            },
            &quotas,
            Duration::from_secs(1),
            deadline,
        )
        .await
        .unwrap();
        let mut body = replay.body(&quotas, deadline);
        let frame = body.frame().await.unwrap().unwrap();
        drop(body);
        drop(replay);
        assert_eq!(quotas.memory.available_permits(), available - 3);
        drop(frame);
        assert_eq!(quotas.memory.available_permits(), available);
    }
}
