pub mod backend;
pub mod cdi_upload;
pub mod error;
pub mod nbd_tcp;
pub mod streamer;
pub mod tls;

pub use backend::{
    BlockSink, BlockSource, FileBlockBackend, NbdCommand, NbdEndpointConfig, NbdRequestFrame,
    NbdTransport, DEFAULT_MAX_FRAME_BYTES, DEFAULT_NBD_PORT, NBD_REQUEST_MAGIC,
    NBD_SIMPLE_REPLY_MAGIC,
};
pub use cdi_upload::{upload_file_to_cdi, upload_file_with_client, CdiUploadConfig, CdiUploadResult};
pub use error::StreamError;
pub use nbd_tcp::{TcpNbdBlockSource, TcpNbdPushServer};
pub use streamer::{
    is_all_zero, verify_target_sha256, ChunkedStreamer, LiveStreamProgress, StreamConfig,
    StreamStats, DEFAULT_CHUNK_SIZE, DEFAULT_MAX_IN_FLIGHT,
};
pub use tls::{build_rustls_client_config, ensure_crypto_provider, parse_sha256_fingerprint};
