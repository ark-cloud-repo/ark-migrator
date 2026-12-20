use thiserror::Error;

#[derive(Debug, Error)]
pub enum StreamError {
    #[error("invalid nbd uri: {0}")]
    InvalidUri(String),

    #[error("invalid nbd frame: {0}")]
    InvalidFrame(String),

    #[error("invalid chunk configuration: {0}")]
    InvalidConfig(String),

    #[error("extent out of bounds: offset={offset} length={length} size={size}")]
    ExtentOutOfBounds { offset: u64, length: u64, size: u64 },

    #[error("pipeline channel closed unexpectedly")]
    ChannelClosed,

    #[error("checksum mismatch: expected {expected}, actual {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("nbd protocol error: {0}")]
    Protocol(String),

    #[error("tls configuration error: {0}")]
    Tls(String),

    #[error("cdi upload error: {0}")]
    Upload(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core error: {0}")]
    Core(#[from] migrator_core::MigratorError),
}
