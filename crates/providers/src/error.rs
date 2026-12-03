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

    #[error("json parse error: {0}")]
    Json(#[from] serde_json::Error),
}
