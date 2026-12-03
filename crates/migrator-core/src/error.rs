use thiserror::Error;

#[derive(Debug, Error)]
pub enum MigratorError {
    #[error("invalid state transition from {from} to {to}")]
    InvalidTransition { from: String, to: String },

    #[error("missing prerequisite phase {phase} before {target}")]
    MissingPrerequisite { phase: String, target: String },

    #[error("rollback unsafe: cutover already modified source VM state")]
    RollbackUnsafe,

    #[error("checkpoint not found for job {0}")]
    CheckpointNotFound(String),

    #[error("invalid job id: {0}")]
    InvalidJobId(String),

    #[error("checksum mismatch: expected {expected}, actual {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}
