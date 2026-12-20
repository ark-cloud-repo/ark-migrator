use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use crate::backend::{
    BlockSink, BlockSource, BoxFuture, NbdCommand, NbdEndpointConfig, NbdRequestFrame,
    NbdTransport, DEFAULT_MAX_FRAME_BYTES, NBD_SIMPLE_REPLY_MAGIC,
};
use crate::error::StreamError;

pub const NBD_MAGIC: u64 = 0x4e42_444d_4147_4943;
pub const NBD_IHAVEOPT: u64 = 0x4948_4156_454f_5054;
pub const NBD_REP_MAGIC: u64 = 0x0003_e889_0455_65a9;

pub const NBD_FLAG_FIXED_NEWSTYLE: u16 = 1;
pub const NBD_FLAG_NO_ZEROES: u16 = 2;
pub const NBD_FLAG_C_FIXED_NEWSTYLE: u32 = 1;
pub const NBD_FLAG_C_NO_ZEROES: u32 = 2;

pub const NBD_OPT_GO: u32 = 7;
pub const NBD_OPT_ABORT: u32 = 2;

pub const NBD_REP_ACK: u32 = 1;
pub const NBD_REP_INFO: u32 = 3;
pub const NBD_REP_ERR_UNKNOWN: u32 = 0x8000_0006;

pub const NBD_INFO_EXPORT: u16 = 0;

pub const NBD_FLAG_HAS_FLAGS: u16 = 1 << 0;
pub const NBD_FLAG_SEND_FLUSH: u16 = 1 << 2;
pub const NBD_FLAG_SEND_TRIM: u16 = 1 << 5;
pub const NBD_FLAG_SEND_WRITE_ZEROES: u16 = 1 << 6;

const MAX_OPT_LEN: usize = 64 * 1024;

pub struct TcpNbdBlockSource {
    stream: Arc<Mutex<TcpStream>>,
    size: u64,
    max_frame_bytes: usize,
    next_handle: Arc<Mutex<u64>>,
}

impl TcpNbdBlockSource {
    pub async fn connect(
        config: &NbdEndpointConfig,
        pinned_addrs: &[SocketAddr],
    ) -> Result<Self, StreamError> {
        if config.tls_enabled {
            return Err(StreamError::Protocol(
                "nbds:// (NBD STARTTLS) is not yet supported; refusing plaintext fallback"
                    .to_string(),
            ));
        }
        let NbdTransport::Tcp { .. } = &config.transport else {
            return Err(StreamError::InvalidUri(
                "TcpNbdBlockSource requires tcp transport".to_string(),
            ));
        };
        let addr = pinned_addrs
            .first()
            .copied()
            .ok_or_else(|| StreamError::InvalidUri("no pinned address supplied".to_string()))?;
        let max_frame = if config.max_frame_bytes == 0 {
            DEFAULT_MAX_FRAME_BYTES
        } else {
            config.max_frame_bytes.min(DEFAULT_MAX_FRAME_BYTES)
        };
        Self::connect_addr(addr, &config.export_name, max_frame).await
    }

    pub async fn connect_addr(
        addr: SocketAddr,
        export_name: &str,
        max_frame_bytes: usize,
    ) -> Result<Self, StreamError> {
        let mut stream = TcpStream::connect(addr).await?;
        let magic = stream.read_u64().await?;
        if magic != NBD_MAGIC {
            return Err(StreamError::Protocol(format!(
                "unexpected NBD magic 0x{magic:016x}"
            )));
        }
        let ihaveopt = stream.read_u64().await?;
        if ihaveopt != NBD_IHAVEOPT {
            return Err(StreamError::Protocol(format!(
                "unexpected NBD IHAVEOPT 0x{ihaveopt:016x}"
            )));
        }
        let handshake_flags = stream.read_u16().await?;
        if handshake_flags & NBD_FLAG_FIXED_NEWSTYLE == 0 {
            return Err(StreamError::Protocol(
                "server does not support fixed newstyle handshake".to_string(),
            ));
        }
        let mut client_flags = NBD_FLAG_C_FIXED_NEWSTYLE;
        if handshake_flags & NBD_FLAG_NO_ZEROES != 0 {
            client_flags |= NBD_FLAG_C_NO_ZEROES;
        }
        stream.write_u32(client_flags).await?;

        let name_bytes = export_name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err(StreamError::Protocol("export name too long".to_string()));
        }
        let opt_len = 4 + name_bytes.len() + 2;
        stream.write_u64(NBD_IHAVEOPT).await?;
        stream.write_u32(NBD_OPT_GO).await?;
        stream.write_u32(opt_len as u32).await?;
        stream.write_u32(name_bytes.len() as u32).await?;
        stream.write_all(name_bytes).await?;
        stream.write_u16(0).await?;
        stream.flush().await?;

        let mut export_size: Option<u64> = None;
        loop {
            let rep_magic = stream.read_u64().await?;
            if rep_magic != NBD_REP_MAGIC {
                return Err(StreamError::Protocol(format!(
                    "unexpected NBD option reply magic 0x{rep_magic:016x}"
                )));
            }
            let _opt = stream.read_u32().await?;
            let rep_type = stream.read_u32().await?;
            let rep_len = stream.read_u32().await? as usize;
            if rep_len > MAX_OPT_LEN {
                return Err(StreamError::Protocol(
                    "NBD option reply exceeded limit".to_string(),
                ));
            }
            let mut payload = vec![0u8; rep_len];
            if rep_len > 0 {
                stream.read_exact(&mut payload).await?;
            }
            if rep_type == NBD_REP_INFO {
                if payload.len() >= 12 {
                    let info_type = u16::from_be_bytes([payload[0], payload[1]]);
                    if info_type == NBD_INFO_EXPORT {
                        let sz = u64::from_be_bytes(payload[2..10].try_into().unwrap());
                        export_size = Some(sz);
                    }
                }
            } else if rep_type == NBD_REP_ACK {
                break;
            } else if rep_type & 0x8000_0000 != 0 {
                let msg = String::from_utf8_lossy(&payload);
                return Err(StreamError::Protocol(format!(
                    "NBD server rejected NBD_OPT_GO (0x{rep_type:08x}): {msg}"
                )));
            }
        }

        let size = export_size.ok_or_else(|| {
            StreamError::Protocol("NBD server did not return NBD_INFO_EXPORT size".to_string())
        })?;
        let effective_max = if max_frame_bytes == 0 {
            DEFAULT_MAX_FRAME_BYTES
        } else {
            max_frame_bytes.min(DEFAULT_MAX_FRAME_BYTES)
        };

        Ok(Self {
            stream: Arc::new(Mutex::new(stream)),
            size,
            max_frame_bytes: effective_max,
            next_handle: Arc::new(Mutex::new(1)),
        })
    }

    pub async fn disconnect(&self) -> Result<(), StreamError> {
        let mut handle_guard = self.next_handle.lock().await;
        let handle = *handle_guard;
        *handle_guard += 1;
        drop(handle_guard);

        let frame = NbdRequestFrame {
            flags: 0,
            command: NbdCommand::Disconnect,
            handle,
            offset: 0,
            length: 0,
        };
        let mut stream = self.stream.lock().await;
        stream.write_all(&frame.to_bytes()).await?;
        stream.flush().await?;
        Ok(())
    }
}

impl BlockSource for TcpNbdBlockSource {
    fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, Result<Vec<u8>, StreamError>> {
        Box::pin(async move {
            if len == 0 {
                return Ok(Vec::new());
            }
            let end = offset.checked_add(len as u64).ok_or(StreamError::ExtentOutOfBounds {
                offset,
                length: len as u64,
                size: self.size,
            })?;
            if end > self.size {
                return Err(StreamError::ExtentOutOfBounds {
                    offset,
                    length: len as u64,
                    size: self.size,
                });
            }

            let mut out = Vec::with_capacity(len);
            let mut pos = offset;
            let mut remaining = len;

            while remaining > 0 {
                let step = remaining.min(self.max_frame_bytes);
                let mut handle_guard = self.next_handle.lock().await;
                let handle = *handle_guard;
                *handle_guard += 1;
                drop(handle_guard);

                let frame = NbdRequestFrame {
                    flags: 0,
                    command: NbdCommand::Read,
                    handle,
                    offset: pos,
                    length: step as u32,
                };
                let mut stream = self.stream.lock().await;
                stream.write_all(&frame.to_bytes()).await?;
                stream.flush().await?;

                let reply_magic = stream.read_u32().await?;
                if reply_magic != NBD_SIMPLE_REPLY_MAGIC {
                    return Err(StreamError::InvalidFrame(format!(
                        "bad reply magic 0x{reply_magic:08x}"
                    )));
                }
                let err_code = stream.read_u32().await?;
                let reply_handle = stream.read_u64().await?;
                if err_code != 0 {
                    return Err(StreamError::Protocol(format!(
                        "NBD_CMD_READ failed with error {err_code}"
                    )));
                }
                if reply_handle != handle {
                    return Err(StreamError::Protocol(format!(
                        "NBD reply handle mismatch: expected {handle}, got {reply_handle}"
                    )));
                }
                let mut buf = vec![0u8; step];
                stream.read_exact(&mut buf).await?;
                drop(stream);

                out.extend_from_slice(&buf);
                pos += step as u64;
                remaining -= step;
            }
            Ok(out)
        })
    }

    fn size_bytes(&self) -> BoxFuture<'_, Result<u64, StreamError>> {
        Box::pin(async move { Ok(self.size) })
    }
}

pub struct TcpNbdPushServer {
    listener: TcpListener,
    expected_export_name: String,
    allowed_peer_ips: Vec<IpAddr>,
    export_size: u64,
}

impl TcpNbdPushServer {
    pub async fn bind(
        listen: SocketAddr,
        expected_export_name: String,
        allowed_peer_ips: Vec<IpAddr>,
        export_size: u64,
    ) -> Result<Self, StreamError> {
        let listener = TcpListener::bind(listen).await?;
        Ok(Self {
            listener,
            expected_export_name,
            allowed_peer_ips,
            export_size,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, StreamError> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn accept_and_serve(
        &self,
        sink: Arc<dyn BlockSink>,
        read_source: Option<Arc<dyn BlockSource>>,
    ) -> Result<u64, StreamError> {
        let (mut stream, peer) = self.listener.accept().await?;
        if !self.allowed_peer_ips.is_empty() && !self.allowed_peer_ips.contains(&peer.ip()) {
            return Err(StreamError::Protocol(format!(
                "rejected NBD peer IP {}",
                peer.ip()
            )));
        }

        server_handshake(&mut stream, &self.expected_export_name, self.export_size).await?;
        let mut bytes_written = 0u64;

        loop {
            let mut hdr = [0u8; 28];
            if let Err(e) = stream.read_exact(&mut hdr).await {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    break;
                }
                return Err(StreamError::Io(e));
            }
            let req = NbdRequestFrame::from_bytes(&hdr)?;
            match req.command {
                NbdCommand::Read => {
                    let data = match &read_source {
                        Some(src) => src.read_at(req.offset, req.length as usize).await?,
                        None => vec![0u8; req.length as usize],
                    };
                    if data.len() != req.length as usize {
                        write_simple_reply(&mut stream, 5, req.handle, &[]).await?;
                    } else {
                        write_simple_reply(&mut stream, 0, req.handle, &data).await?;
                    }
                }
                NbdCommand::Write => {
                    if req.length as usize > DEFAULT_MAX_FRAME_BYTES {
                        return Err(StreamError::InvalidFrame(
                            "NBD write frame exceeded max size".to_string(),
                        ));
                    }
                    let mut buf = vec![0u8; req.length as usize];
                    if req.length > 0 {
                        stream.read_exact(&mut buf).await?;
                    }
                    sink.write_at(req.offset, &buf).await?;
                    bytes_written = bytes_written.saturating_add(buf.len() as u64);
                    write_simple_reply(&mut stream, 0, req.handle, &[]).await?;
                }
                NbdCommand::WriteZeroes => {
                    let mut remaining = req.length as usize;
                    let mut offset = req.offset;
                    let zero_block = vec![0u8; remaining.min(64 * 1024)];
                    while remaining > 0 {
                        let step = remaining.min(zero_block.len());
                        sink.write_at(offset, &zero_block[..step]).await?;
                        offset += step as u64;
                        remaining -= step;
                    }
                    write_simple_reply(&mut stream, 0, req.handle, &[]).await?;
                }
                NbdCommand::Flush => {
                    sink.flush().await?;
                    write_simple_reply(&mut stream, 0, req.handle, &[]).await?;
                }
                NbdCommand::Trim => {
                    write_simple_reply(&mut stream, 0, req.handle, &[]).await?;
                }
                NbdCommand::Disconnect => {
                    sink.flush().await?;
                    break;
                }
            }
        }
        Ok(bytes_written)
    }
}

async fn server_handshake(
    stream: &mut TcpStream,
    expected_export: &str,
    export_size: u64,
) -> Result<(), StreamError> {
    stream.write_u64(NBD_MAGIC).await?;
    stream.write_u64(NBD_IHAVEOPT).await?;
    stream
        .write_u16(NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES)
        .await?;
    stream.flush().await?;

    let client_flags = stream.read_u32().await?;
    if client_flags & NBD_FLAG_C_FIXED_NEWSTYLE == 0 {
        return Err(StreamError::Protocol(
            "client did not negotiate fixed newstyle".to_string(),
        ));
    }

    loop {
        let magic = stream.read_u64().await?;
        if magic != NBD_IHAVEOPT {
            return Err(StreamError::Protocol(format!(
                "bad option magic 0x{magic:016x}"
            )));
        }
        let opt = stream.read_u32().await?;
        let opt_len = stream.read_u32().await? as usize;
        if opt_len > MAX_OPT_LEN {
            return Err(StreamError::Protocol("option payload too large".to_string()));
        }
        let mut payload = vec![0u8; opt_len];
        if opt_len > 0 {
            stream.read_exact(&mut payload).await?;
        }

        if opt == NBD_OPT_ABORT {
            write_opt_reply(stream, opt, NBD_REP_ACK, &[]).await?;
            return Err(StreamError::Protocol("client aborted negotiation".to_string()));
        }
        if opt != NBD_OPT_GO {
            write_opt_reply(stream, opt, NBD_REP_ERR_UNKNOWN, b"unsupported option").await?;
            continue;
        }
        if payload.len() < 6 {
            return Err(StreamError::Protocol("truncated NBD_OPT_GO payload".to_string()));
        }
        let name_len = u32::from_be_bytes(payload[0..4].try_into().unwrap()) as usize;
        if payload.len() < 4 + name_len + 2 {
            return Err(StreamError::Protocol("invalid NBD_OPT_GO export length".to_string()));
        }
        let got_name = std::str::from_utf8(&payload[4..4 + name_len])
            .map_err(|_| StreamError::Protocol("non-utf8 export name".to_string()))?;
        if got_name != expected_export {
            write_opt_reply(stream, opt, NBD_REP_ERR_UNKNOWN, b"unknown export").await?;
            return Err(StreamError::Protocol(format!(
                "unexpected export name {got_name}"
            )));
        }

        let mut info = Vec::with_capacity(12);
        info.extend_from_slice(&NBD_INFO_EXPORT.to_be_bytes());
        info.extend_from_slice(&export_size.to_be_bytes());
        let tx_flags = NBD_FLAG_HAS_FLAGS
            | NBD_FLAG_SEND_FLUSH
            | NBD_FLAG_SEND_TRIM
            | NBD_FLAG_SEND_WRITE_ZEROES;
        info.extend_from_slice(&tx_flags.to_be_bytes());
        write_opt_reply(stream, opt, NBD_REP_INFO, &info).await?;
        write_opt_reply(stream, opt, NBD_REP_ACK, &[]).await?;
        return Ok(());
    }
}

async fn write_opt_reply(
    stream: &mut TcpStream,
    opt: u32,
    rep_type: u32,
    payload: &[u8],
) -> Result<(), StreamError> {
    stream.write_u64(NBD_REP_MAGIC).await?;
    stream.write_u32(opt).await?;
    stream.write_u32(rep_type).await?;
    stream.write_u32(payload.len() as u32).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await?;
    Ok(())
}

async fn write_simple_reply(
    stream: &mut TcpStream,
    error: u32,
    handle: u64,
    data: &[u8],
) -> Result<(), StreamError> {
    stream.write_u32(NBD_SIMPLE_REPLY_MAGIC).await?;
    stream.write_u32(error).await?;
    stream.write_u64(handle).await?;
    if !data.is_empty() {
        stream.write_all(data).await?;
    }
    stream.flush().await?;
    Ok(())
}
