use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("invalid CBT payload: {0}")]
    InvalidCbt(String),

    #[error("invalid vddk configuration: {0}")]
    InvalidVddkConfig(String),

    #[error("invalid openstack neutron topology: {0}")]
    InvalidOpenStack(String),

    #[error("invalid proxmox vm config: {0}")]
    InvalidProxmoxConfig(String),

    #[error("endpoint blocked by ssrf policy: {0}")]
    SsrfBlocked(String),

    #[error("tls configuration error: {0}")]
    TlsConfig(String),

    #[error("http transport error: {0}")]
    Http(String),

    #[error("provider api error ({status}): {message}")]
    ApiError { status: u16, message: String },

    #[error("json parse error: {0}")]
    Json(#[from] serde_json::Error),
}
