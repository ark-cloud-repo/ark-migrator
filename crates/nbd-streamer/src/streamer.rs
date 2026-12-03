use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use migrator_core::{verify_sha256, DiskExtent, StreamingSha256};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::backend::{BlockSink, BlockSource};
use crate::error::StreamError;

pub const DEFAULT_CHUNK_SIZE: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_IN_FLIGHT: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamConfig {
    pub chunk_size: usize,
    pub max_in_flight: usize,
    pub skip_zero_chunks: bool,
    pub verify_sha256: Option<String>,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            skip_zero_chunks: true,
            verify_sha256: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamStats {
    pub bytes_scanned: u64,
    pub bytes_transferred: u64,
    pub zero_chunks_skipped: u64,
    pub chunks_processed: u64,
    pub sha256_hex: String,
}

#[derive(Debug, Default)]
pub struct LiveStreamProgress {
    pub bytes_scanned: AtomicU64,
    pub bytes_transferred: AtomicU64,
    pub zero_chunks_skipped: AtomicU64,
    pub chunks_processed: AtomicU64,
}

impl LiveStreamProgress {
    pub fn snapshot(&self) -> StreamStats {
        StreamStats {
            bytes_scanned: self.bytes_scanned.load(Ordering::Relaxed),
            bytes_transferred: self.bytes_transferred.load(Ordering::Relaxed),
            zero_chunks_skipped: self.zero_chunks_skipped.load(Ordering::Relaxed),
            chunks_processed: self.chunks_processed.load(Ordering::Relaxed),
            sha256_hex: String::new(),
        }
    }
}

pub fn is_all_zero(buf: &[u8]) -> bool {
    let chunks = buf.chunks_exact(16);
    let rem = chunks.remainder();
    for chunk in chunks {
        if u128::from_ne_bytes(chunk.try_into().unwrap()) != 0 {
            return false;
        }
    }
    rem.iter().all(|&b| b == 0)
}

#[derive(Debug)]
struct DataChunk {
    offset: u64,
    data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ChunkedStreamer {
    config: StreamConfig,
    live: Arc<LiveStreamProgress>,
}

impl ChunkedStreamer {
    pub fn new(config: StreamConfig) -> Result<Self, StreamError> {
        if config.chunk_size == 0 {
            return Err(StreamError::InvalidConfig(
                "chunk_size must be greater than zero".to_string(),
            ));
        }
        if config.max_in_flight == 0 {
            return Err(StreamError::InvalidConfig(
                "max_in_flight must be greater than zero".to_string(),
            ));
        }
        Ok(Self {
            config,
            live: Arc::new(LiveStreamProgress::default()),
        })
    }

    pub fn live_progress(&self) -> Arc<LiveStreamProgress> {
        Arc::clone(&self.live)
    }

    pub async fn stream_full<S, D>(
        &self,
        source: Arc<S>,
        sink: Arc<D>,
    ) -> Result<StreamStats, StreamError>
    where
        S: BlockSource + 'static,
        D: BlockSink + 'static,
    {
        let total_size = source.size_bytes().await?;
        let extents = if total_size == 0 {
            Vec::new()
        } else {
            vec![DiskExtent {
                offset: 0,
                length: total_size,
                dirty: true,
            }]
        };
        self.stream_extents(source, sink, &extents).await
    }

    pub async fn stream_extents<S, D>(
        &self,
        source: Arc<S>,
        sink: Arc<D>,
        extents: &[DiskExtent],
    ) -> Result<StreamStats, StreamError>
    where
        S: BlockSource + 'static,
        D: BlockSink + 'static,
    {
        let source_size = source.size_bytes().await?;
        let mut dirty_extents: Vec<DiskExtent> =
            extents.iter().filter(|e| e.dirty && e.length > 0).cloned().collect();
        dirty_extents.sort_by_key(|e| e.offset);

        for ext in &dirty_extents {
            let end = ext.end().ok_or(StreamError::ExtentOutOfBounds {
                offset: ext.offset,
                length: ext.length,
                size: source_size,
            })?;
            if end > source_size {
                return Err(StreamError::ExtentOutOfBounds {
                    offset: ext.offset,
                    length: ext.length,
                    size: source_size,
                });
            }
        }

        let (tx, mut rx) = mpsc::channel::<DataChunk>(self.config.max_in_flight);
        let chunk_size = self.config.chunk_size;
        let skip_zero = self.config.skip_zero_chunks;
        let live_prod = Arc::clone(&self.live);

        let producer = tokio::spawn(async move {
            let mut hasher = StreamingSha256::new();
            let mut scanned = 0u64;
            let mut zero_skipped = 0u64;
            let mut chunks = 0u64;

            for ext in dirty_extents {
                let mut pos = ext.offset;
                let end = ext.offset + ext.length;
                while pos < end {
                    let to_read = ((end - pos) as usize).min(chunk_size);
                    let data = source.read_at(pos, to_read).await?;
                    if data.len() != to_read {
                        return Err(StreamError::ExtentOutOfBounds {
                            offset: pos,
                            length: to_read as u64,
                            size: source_size,
                        });
                    }
                    hasher.update(&data);
                    let len_u64 = data.len() as u64;
                    scanned += len_u64;
                    chunks += 1;
                    live_prod.bytes_scanned.fetch_add(len_u64, Ordering::Relaxed);
                    live_prod.chunks_processed.fetch_add(1, Ordering::Relaxed);

                    if skip_zero && is_all_zero(&data) {
                        zero_skipped += 1;
                        live_prod
                            .zero_chunks_skipped
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        tx.send(DataChunk { offset: pos, data })
                            .await
                            .map_err(|_| StreamError::ChannelClosed)?;
                    }
                    pos += len_u64;
                }
            }

            Ok::<(u64, u64, u64, String), StreamError>((
                scanned,
                zero_skipped,
                chunks,
                hasher.finalize_hex(),
            ))
        });

        let live_cons = Arc::clone(&self.live);
        let consumer = tokio::spawn(async move {
            let mut transferred = 0u64;
            while let Some(chunk) = rx.recv().await {
                sink.write_at(chunk.offset, &chunk.data).await?;
                let len_u64 = chunk.data.len() as u64;
                transferred += len_u64;
                live_cons
                    .bytes_transferred
                    .fetch_add(len_u64, Ordering::Relaxed);
            }
            sink.flush().await?;
            Ok::<u64, StreamError>(transferred)
        });

        let (prod_res, cons_res) = tokio::join!(producer, consumer);
        let (bytes_scanned, zero_chunks_skipped, chunks_processed, sha256_hex) = prod_res
            .map_err(|e| StreamError::InvalidConfig(e.to_string()))??;
        let bytes_transferred = cons_res
            .map_err(|e| StreamError::InvalidConfig(e.to_string()))??;

        if let Some(expected) = &self.config.verify_sha256 {
            verify_sha256(expected, &sha256_hex).map_err(|err| match err {
                migrator_core::MigratorError::ChecksumMismatch { expected, actual } => {
                    StreamError::ChecksumMismatch { expected, actual }
                }
                other => StreamError::Core(other),
            })?;
        }

        Ok(StreamStats {
            bytes_scanned,
            bytes_transferred,
            zero_chunks_skipped,
            chunks_processed,
            sha256_hex,
        })
    }
}

pub async fn verify_target_sha256<S: BlockSource + ?Sized>(
    target: &S,
    expected_sha256: &str,
    chunk_size: usize,
) -> Result<String, StreamError> {
    let size = target.size_bytes().await?;
    let mut hasher = StreamingSha256::new();
    let step = chunk_size.max(4096);
    let mut pos = 0u64;
    while pos < size {
        let len = ((size - pos) as usize).min(step);
        let buf = target.read_at(pos, len).await?;
        hasher.update(&buf);
        pos += buf.len() as u64;
    }
    let actual = hasher.finalize_hex();
    verify_sha256(expected_sha256, &actual).map_err(|err| match err {
        migrator_core::MigratorError::ChecksumMismatch { expected, actual } => {
            StreamError::ChecksumMismatch { expected, actual }
        }
        other => StreamError::Core(other),
    })?;
    Ok(actual)
}
