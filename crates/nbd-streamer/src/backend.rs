use std::future::Future;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::error::StreamError;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const NBD_REQUEST_MAGIC: u32 = 0x2560_9513;
pub const NBD_SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;
pub const DEFAULT_NBD_PORT: u16 = 10809;
pub const DEFAULT_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

pub trait BlockSource: Send + Sync {
    fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, Result<Vec<u8>, StreamError>>;
    fn size_bytes(&self) -> BoxFuture<'_, Result<u64, StreamError>>;
}

pub trait BlockSink: Send + Sync {
    fn write_at(&self, offset: u64, data: &[u8]) -> BoxFuture<'_, Result<(), StreamError>>;
    fn flush(&self) -> BoxFuture<'_, Result<(), StreamError>>;
    fn size_bytes(&self) -> BoxFuture<'_, Result<u64, StreamError>>;
}

#[derive(Debug, Clone)]
pub struct FileBlockBackend {
    path: PathBuf,
    file: Arc<Mutex<File>>,
}

impl FileBlockBackend {
    pub async fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StreamError> {
        let path_buf = path.as_ref().to_path_buf();
        let file = OpenOptions::new().read(true).open(&path_buf).await?;
        Ok(Self {
            path: path_buf,
            file: Arc::new(Mutex::new(file)),
        })
    }

    pub async fn open_read_write(
        path: impl AsRef<Path>,
        create: bool,
        preallocate_bytes: Option<u64>,
    ) -> Result<Self, StreamError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .open(&path_buf)
            .await?;
        if let Some(len) = preallocate_bytes {
            file.set_len(len).await?;
        }
        Ok(Self {
            path: path_buf,
            file: Arc::new(Mutex::new(file)),
        })
    }

    pub async fn open_fresh_write(
        path: impl AsRef<Path>,
        preallocate_bytes: Option<u64>,
    ) -> Result<Self, StreamError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path_buf)
            .await?;
        if let Some(len) = preallocate_bytes {
            file.set_len(len).await?;
        }
        Ok(Self {
            path: path_buf,
            file: Arc::new(Mutex::new(file)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl BlockSource for FileBlockBackend {
    fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, Result<Vec<u8>, StreamError>> {
        Box::pin(async move {
            let mut guard = self.file.lock().await;
            guard.seek(SeekFrom::Start(offset)).await?;
            let mut buf = vec![0u8; len];
            let mut filled = 0;
            while filled < len {
                let n = guard.read(&mut buf[filled..]).await?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            buf.truncate(filled);
            Ok(buf)
        })
    }

    fn size_bytes(&self) -> BoxFuture<'_, Result<u64, StreamError>> {
        Box::pin(async move {
            let guard = self.file.lock().await;
            let meta = guard.metadata().await?;
            Ok(meta.len())
        })
    }
}

impl BlockSink for FileBlockBackend {
    fn write_at(&self, offset: u64, data: &[u8]) -> BoxFuture<'_, Result<(), StreamError>> {
        let owned = data.to_vec();
        Box::pin(async move {
            let mut guard = self.file.lock().await;
            guard.seek(SeekFrom::Start(offset)).await?;
            guard.write_all(&owned).await?;
            Ok(())
        })
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), StreamError>> {
        Box::pin(async move {
            let mut guard = self.file.lock().await;
            guard.flush().await?;
            guard.sync_all().await?;
            Ok(())
        })
    }

    fn size_bytes(&self) -> BoxFuture<'_, Result<u64, StreamError>> {
        Box::pin(async move {
            let guard = self.file.lock().await;
            let meta = guard.metadata().await?;
            Ok(meta.len())
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NbdTransport {
    Tcp { host: String, port: u16 },
    Unix { socket_path: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NbdEndpointConfig {
    pub transport: NbdTransport,
    pub export_name: String,
    pub tls_enabled: bool,
    pub read_only: bool,
    pub max_frame_bytes: usize,
}

impl NbdEndpointConfig {
    pub fn tcp(host: impl Into<String>, port: u16, export_name: impl Into<String>) -> Self {
        Self {
            transport: NbdTransport::Tcp {
                host: host.into(),
                port,
            },
            export_name: export_name.into(),
            tls_enabled: false,
            read_only: false,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }

    pub fn unix(socket_path: impl Into<PathBuf>, export_name: impl Into<String>) -> Self {
        Self {
            transport: NbdTransport::Unix {
                socket_path: socket_path.into(),
            },
            export_name: export_name.into(),
            tls_enabled: false,
            read_only: false,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }

    pub fn uri(&self) -> String {
        match &self.transport {
            NbdTransport::Tcp { host, port } => {
                let scheme = if self.tls_enabled { "nbds" } else { "nbd" };
                if self.export_name.is_empty() {
                    format!("{scheme}://{host}:{port}")
                } else {
                    format!("{scheme}://{host}:{port}/{}", self.export_name)
                }
            }
            NbdTransport::Unix { socket_path } => {
                let scheme = if self.tls_enabled {
                    "nbds+unix"
                } else {
                    "nbd+unix"
                };
                format!(
                    "{scheme}:///{}?socket={}",
                    self.export_name,
                    socket_path.display()
                )
            }
        }
    }

    pub fn from_uri(uri: &str) -> Result<Self, StreamError> {
        let (scheme, rest) = uri
            .split_once("://")
            .ok_or_else(|| StreamError::InvalidUri(uri.to_string()))?;
        let tls_enabled = match scheme {
            "nbd" | "nbd+unix" => false,
            "nbds" | "nbds+unix" => true,
            _ => return Err(StreamError::InvalidUri(uri.to_string())),
        };
        if scheme.ends_with("+unix") {
            let (path_part, query_part) = rest
                .split_once('?')
                .ok_or_else(|| StreamError::InvalidUri(uri.to_string()))?;
            let export_name = path_part.trim_start_matches('/').to_string();
            let socket_path = query_part
                .split('&')
                .find_map(|kv| kv.strip_prefix("socket="))
                .filter(|s| !s.is_empty())
                .ok_or_else(|| StreamError::InvalidUri(uri.to_string()))?;
            return Ok(Self {
                transport: NbdTransport::Unix {
                    socket_path: PathBuf::from(socket_path),
                },
                export_name,
                tls_enabled,
                read_only: false,
                max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            });
        }

        let (authority, export_name) = match rest.split_once('/') {
            Some((auth, exp)) => (auth, exp.to_string()),
            None => (rest, String::new()),
        };
        if authority.contains('@')
            || rest.contains('?')
            || rest.contains('#')
            || uri.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(StreamError::InvalidUri(
                "credentials, query, fragment, or whitespace in nbd uri are forbidden".to_string(),
            ));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => {
                let parsed = p
                    .parse::<u16>()
                    .map_err(|_| StreamError::InvalidUri(uri.to_string()))?;
                (h.to_string(), parsed)
            }
            _ => {
                if authority.is_empty() {
                    return Err(StreamError::InvalidUri(uri.to_string()));
                }
                (authority.to_string(), DEFAULT_NBD_PORT)
            }
        };

        Ok(Self {
            transport: NbdTransport::Tcp { host, port },
            export_name,
            tls_enabled,
            read_only: false,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum NbdCommand {
    Read = 0,
    Write = 1,
    Disconnect = 2,
    Flush = 3,
    Trim = 4,
    WriteZeroes = 6,
}

impl TryFrom<u16> for NbdCommand {
    type Error = StreamError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Read),
            1 => Ok(Self::Write),
            2 => Ok(Self::Disconnect),
            3 => Ok(Self::Flush),
            4 => Ok(Self::Trim),
            6 => Ok(Self::WriteZeroes),
            other => Err(StreamError::InvalidFrame(format!("unknown command {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NbdRequestFrame {
    pub flags: u16,
    pub command: NbdCommand,
    pub handle: u64,
    pub offset: u64,
    pub length: u32,
}

impl NbdRequestFrame {
    pub fn to_bytes(&self) -> [u8; 28] {
        let mut out = [0u8; 28];
        out[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        out[4..6].copy_from_slice(&self.flags.to_be_bytes());
        out[6..8].copy_from_slice(&(self.command as u16).to_be_bytes());
        out[8..16].copy_from_slice(&self.handle.to_be_bytes());
        out[16..24].copy_from_slice(&self.offset.to_be_bytes());
        out[24..28].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    pub fn from_bytes(buf: &[u8; 28]) -> Result<Self, StreamError> {
        let magic = u32::from_be_bytes(buf[0..4].try_into().unwrap());
        if magic != NBD_REQUEST_MAGIC {
            return Err(StreamError::InvalidFrame(format!(
                "bad magic 0x{magic:08x}"
            )));
        }
        let flags = u16::from_be_bytes(buf[4..6].try_into().unwrap());
        let cmd_raw = u16::from_be_bytes(buf[6..8].try_into().unwrap());
        let command = NbdCommand::try_from(cmd_raw)?;
        let handle = u64::from_be_bytes(buf[8..16].try_into().unwrap());
        let offset = u64::from_be_bytes(buf[16..24].try_into().unwrap());
        let length = u32::from_be_bytes(buf[24..28].try_into().unwrap());
        Ok(Self {
            flags,
            command,
            handle,
            offset,
            length,
        })
    }
}
