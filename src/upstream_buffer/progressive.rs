//! Bounded producer/consumer pipe for finite upstream responses.
use super::{Disk, Error, Quotas, CHUNK};
use bytes::Bytes;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use std::{
    io,
    os::unix::fs::FileExt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::AbortHandle,
    time::{timeout_at, Instant},
};

const QUEUE_DEPTH: usize = 32;
pub(crate) type ProgressiveBody = http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error>;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Progressive {
    memory_segments: u32,
    segment_bytes: u32,
    disk_bytes: u64,
    disk_write_bytes: usize,
    limit: u64,
}

impl Progressive {
    pub(super) fn compile(
        memory_bytes: u64,
        segment_bytes: u64,
        disk_bytes: u64,
        disk_write_bytes: Option<u64>,
        limit: u64,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            (1024..=CHUNK as u64).contains(&segment_bytes) && segment_bytes % 1024 == 0,
            "progressive segments must be 1 to 16 KiB in whole KiB"
        );
        anyhow::ensure!(
            (segment_bytes..=segment_bytes * 64).contains(&memory_bytes)
                && memory_bytes % segment_bytes == 0
                && disk_bytes <= limit.min(256 * 1024 * 1024),
            "progressive buffering requires 1 to 64 whole memory segments and bounded disk"
        );
        anyhow::ensure!(
            disk_write_bytes.is_none_or(|bytes| {
                disk_bytes >= bytes
                    && (segment_bytes..=CHUNK as u64).contains(&bytes)
                    && bytes % segment_bytes == 0
            }),
            "progressive disk write batch must fit disk and contain whole segments up to 16 KiB"
        );
        Ok(Self {
            memory_segments: (memory_bytes / segment_bytes) as u32,
            segment_bytes: segment_bytes as u32,
            disk_bytes,
            disk_write_bytes: disk_write_bytes.unwrap_or(segment_bytes) as usize,
            limit,
        })
    }

    pub(super) fn validate_storage(self, storage: Option<&super::Storage>) -> anyhow::Result<()> {
        let (memory, disk) =
            storage.map_or((128 * 1024 * 1024, 0), |s| (s.memory_bytes, s.disk_bytes));
        anyhow::ensure!(
            u64::from(self.memory_segments * self.segment_bytes) <= memory
                && self.disk_bytes <= disk,
            "progressive buffering window exceeds storage quota"
        );
        Ok(())
    }

    pub(crate) fn start(
        self,
        origin: crate::body::ProxyBody,
        quotas: &Quotas,
        idle: Duration,
        deadline: Instant,
        read_paused: Option<Arc<AtomicBool>>,
    ) -> Result<ProgressiveBody, Error> {
        let memory = quotas
            .memory
            .clone()
            .try_acquire_many_owned(self.memory_segments * self.segment_bytes)
            .map_err(|_| Error::Capacity)?;
        let window = Arc::new(Window {
            slots: Arc::new(Semaphore::new(self.memory_segments as usize)),
            recycled: Mutex::new(Vec::new()),
            segment_bytes: self.segment_bytes as usize,
            _memory: memory,
        });
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
        let quotas = quotas.clone();
        let worker_quotas = quotas.clone();
        let worker = tokio::spawn(async move {
            let result = self
                .produce(
                    origin,
                    &tx,
                    &window,
                    &worker_quotas,
                    (idle, deadline),
                    read_paused.as_deref(),
                )
                .await;
            let _ = tx.send(Message::End(result)).await;
        });
        let input = Input {
            rx,
            worker: worker.abort_handle(),
        };
        let frames = futures_util::stream::try_unfold(
            (input, quotas),
            move |(mut input, quotas)| async move {
                let frame = match input.rx.recv().await {
                    Some(Message::Frame(frame)) => frame,
                    Some(Message::File(file, offset, size)) => {
                        Frame::data(quotas.load(file, offset, size, deadline).await?)
                    }
                    Some(Message::End(result)) => return result.map(|_| None),
                    None => return Err(io::Error::other("progressive response producer stopped")),
                };
                Ok(Some((frame, (input, quotas))))
            },
        );
        Ok(StreamBody::new(frames).boxed_unsync())
    }

    async fn produce(
        self,
        mut origin: crate::body::ProxyBody,
        tx: &mpsc::Sender<Message>,
        window: &Arc<Window>,
        quotas: &Quotas,
        (idle, deadline): (Duration, Instant),
        read_paused: Option<&AtomicBool>,
    ) -> io::Result<()> {
        let mut disk = None::<Arc<Disk>>;
        let mut disk_offset = 0;
        let mut length = 0u64;
        while let Some(frame) = timeout_at(deadline.min(Instant::now() + idle), origin.frame())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "progressive upstream read"))?
        {
            let frame = frame.map_err(io::Error::other)?;
            let data = match frame.into_data() {
                Ok(data) => data,
                Err(frame) => {
                    Self::send(tx, Message::Frame(frame), deadline).await?;
                    continue;
                }
            };
            length = length.saturating_add(data.len() as u64);
            if length > self.limit {
                return Err(io::Error::other("progressive response exceeds body limit"));
            }
            let segment_bytes = self.segment_bytes as usize;
            let mut offset = 0;
            while offset < data.len() {
                let segment_end = (offset + segment_bytes).min(data.len());
                // Reserve queue capacity before allocating a segment or issuing a write.
                let entry = match tx.try_reserve() {
                    Ok(entry) => entry,
                    Err(mpsc::error::TrySendError::Full(())) => {
                        // The upstream read timer does not run while the pipe
                        // has explicitly paused origin reads for downstream capacity.
                        mark_read_pause(read_paused);
                        timeout_at(deadline, tx.reserve())
                            .await?
                            .map_err(io::Error::other)?
                    }
                    Err(error) => return Err(io::Error::other(error)),
                };
                if let Ok(slot) = window.slots.clone().try_acquire_owned() {
                    entry.send(Message::Frame(Frame::data(
                        window.segment(&data[offset..segment_end], slot),
                    )));
                    offset = segment_end;
                    continue;
                }
                let remaining_disk = (self.disk_bytes - disk_offset) as usize;
                if segment_end - offset <= remaining_disk {
                    mark_read_pause(read_paused);
                    if disk.is_none() {
                        disk = quotas
                            .open_spill(self.disk_bytes, deadline)
                            .await?
                            .map(Arc::new);
                    }
                    if let Some(file) = &disk {
                        let available = data.len() - offset;
                        let count = if available <= remaining_disk
                            && available <= self.disk_write_bytes
                        {
                            available
                        } else {
                            self.disk_write_bytes.min(remaining_disk).min(available) / segment_bytes
                                * segment_bytes
                        };
                        let segment = data.slice(offset..offset + count);
                        let at = disk_offset;
                        let writer = file.clone();
                        quotas
                            .storage(deadline, move || writer.file.write_all_at(&segment, at))
                            .await?;
                        crate::diagnostics::emit(
                            "progressive_disk_write",
                            || serde_json::json!({"bytes": count, "offset": at}),
                        );
                        entry.send(Message::File(file.clone(), at, count));
                        disk_offset += count as u64;
                        offset += count;
                        continue;
                    }
                }
                mark_read_pause(read_paused);
                let slot = timeout_at(deadline, window.slots.clone().acquire_owned())
                    .await?
                    .map_err(io::Error::other)?;
                entry.send(Message::Frame(Frame::data(
                    window.segment(&data[offset..segment_end], slot),
                )));
                offset = segment_end;
            }
        }
        Ok(())
    }

    async fn send(
        tx: &mpsc::Sender<Message>,
        message: Message,
        deadline: Instant,
    ) -> io::Result<()> {
        timeout_at(deadline, tx.send(message))
            .await?
            .map_err(io::Error::other)
    }
}

fn mark_read_pause(read_paused: Option<&AtomicBool>) {
    if let Some(paused) = read_paused {
        paused.store(true, Ordering::Relaxed);
    }
}

enum Message {
    Frame(Frame<Bytes>),
    File(Arc<Disk>, u64, usize),
    End(io::Result<()>),
}

struct Input {
    rx: mpsc::Receiver<Message>,
    worker: AbortHandle,
}

impl Drop for Input {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct Window {
    slots: Arc<Semaphore>,
    recycled: Mutex<Vec<Vec<u8>>>,
    segment_bytes: usize,
    _memory: OwnedSemaphorePermit,
}

impl Window {
    fn segment(self: &Arc<Self>, data: &[u8], slot: OwnedSemaphorePermit) -> Bytes {
        let mut buffer = self
            .recycled
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.segment_bytes));
        buffer.extend_from_slice(data);
        Bytes::from_owner(Segment {
            window: self.clone(),
            buffer,
            _slot: slot,
        })
    }
}

struct Segment {
    window: Arc<Window>,
    buffer: Vec<u8>,
    _slot: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Segment {
    fn as_ref(&self) -> &[u8] {
        &self.buffer
    }
}

impl Drop for Segment {
    fn drop(&mut self) {
        self.buffer.clear();
        self.window
            .recycled
            .lock()
            .unwrap()
            .push(std::mem::take(&mut self.buffer));
    }
}
