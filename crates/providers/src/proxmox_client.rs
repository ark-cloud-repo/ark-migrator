use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use zeroize::ZeroizeOnDrop;

use crate::error::ProviderError;
use crate::proxmox::{parse_proxmox_vm_config, ProxmoxVmConfig};
use crate::ssrf::{build_pinned_https_client, build_pinned_https_client_with_addrs, SsrfPolicy};

#[derive(Clone, ZeroizeOnDrop)]
pub struct SecretToken(String);

impl SecretToken {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone)]
pub struct ProxmoxEndpoint {
    pub endpoint_url: String,
    pub node_name: Option<String>,
    pub token_id: String,
    pub token_secret: SecretToken,
    pub ca_pem: Option<String>,
    pub tls_fingerprint_sha256: Option<String>,
    pub allow_private_lan: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredProxmoxVm {
    pub vm_id: u32,
    pub node: String,
    pub name: String,
    pub status: String,
    pub config: ProxmoxVmConfig,
}

pub struct ProxmoxApiClient {
    endpoint: ProxmoxEndpoint,
}

impl ProxmoxApiClient {
    pub fn new(endpoint: ProxmoxEndpoint) -> Self {
        Self { endpoint }
    }

    fn auth_header(&self) -> String {
        format!(
            "PVEAPIToken={}={}",
            self.endpoint.token_id.trim(),
            self.endpoint.token_secret.expose().trim()
        )
    }

    async fn build_client(&self, policy: &SsrfPolicy) -> Result<(Client, Url), ProviderError> {
        build_pinned_https_client(
            &self.endpoint.endpoint_url,
            policy,
            self.endpoint.allow_private_lan,
            self.endpoint.ca_pem.as_deref(),
            self.endpoint.tls_fingerprint_sha256.as_deref(),
        )
        .await
    }

    pub async fn discover_vms(
        &self,
        policy: &SsrfPolicy,
    ) -> Result<Vec<DiscoveredProxmoxVm>, ProviderError> {
        let (client, base_url) = self.build_client(policy).await?;
        self.discover_vms_with_client(&client, &base_url).await
    }

    pub async fn discover_vms_pinned(
        &self,
        parsed: Url,
        addrs: &[SocketAddr],
    ) -> Result<Vec<DiscoveredProxmoxVm>, ProviderError> {
        let (client, base_url) = build_pinned_https_client_with_addrs(
            parsed,
            addrs,
            self.endpoint.ca_pem.as_deref(),
            self.endpoint.tls_fingerprint_sha256.as_deref(),
        )?;
        self.discover_vms_with_client(&client, &base_url).await
    }

    async fn discover_vms_with_client(
        &self,
        client: &Client,
        base_url: &Url,
    ) -> Result<Vec<DiscoveredProxmoxVm>, ProviderError> {
        let auth = self.auth_header();
        let list_url = join_api_path(base_url, "/api2/json/cluster/resources?type=vm")?;
        let resp = client
            .get(list_url)
            .header(reqwest::header::AUTHORIZATION, &auth)
            .send()
            .await
            .map_err(|e| ProviderError::Http(sanitize_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ProviderError::ApiError {
                status: status.as_u16(),
                message: format!("cluster resources query failed with status {status}"),
            });
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| ProviderError::Http(sanitize_reqwest_error(&e)))?;
        let items = body
            .get("data")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                ProviderError::InvalidProxmoxConfig(
                    "expected array in cluster resources data".to_string(),
                )
            })?;

        let filter_node = self
            .endpoint
            .node_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut out = Vec::new();
        for item in items {
            if item.get("type").and_then(|v| v.as_str()) != Some("qemu") {
                continue;
            }
            if item.get("template").and_then(|v| v.as_u64()).unwrap_or(0) == 1 {
                continue;
            }
            let Some(node) = item.get("node").and_then(|v| v.as_str()) else {
                continue;
            };
            if let Some(want_node) = filter_node {
                if node != want_node {
                    continue;
                }
            }
            let Some(vmid_u64) = item.get("vmid").and_then(|v| v.as_u64()) else {
                continue;
            };
            let vmid = vmid_u64 as u32;
            let vm_status = item
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let cfg_url = join_api_path(base_url, &format!("/api2/json/nodes/{node}/qemu/{vmid}/config"))?;
            let cfg_resp = client
                .get(cfg_url)
                .header(reqwest::header::AUTHORIZATION, &auth)
                .send()
                .await
                .map_err(|e| ProviderError::Http(sanitize_reqwest_error(&e)))?;
            let cfg_status = cfg_resp.status();
            if !cfg_status.is_success() {
                return Err(ProviderError::ApiError {
                    status: cfg_status.as_u16(),
                    message: format!("vm config query failed for {node}/{vmid}"),
                });
            }
            let cfg_text = cfg_resp
                .text()
                .await
                .map_err(|e| ProviderError::Http(sanitize_reqwest_error(&e)))?;
            let config = parse_proxmox_vm_config(&cfg_text)?;
            let name = config
                .name
                .clone()
                .or_else(|| item.get("name").and_then(|v| v.as_str()).map(ToString::to_string))
                .unwrap_or_else(|| format!("vm-{vmid}"));
            out.push(DiscoveredProxmoxVm {
                vm_id: vmid,
                node: node.to_string(),
                name,
                status: vm_status,
                config,
            });
        }

        out.sort_by_key(|v| (v.node.clone(), v.vm_id));
        Ok(out)
    }

    pub async fn shutdown_vm_and_wait(
        &self,
        policy: &SsrfPolicy,
        node: &str,
        vmid: u32,
        timeout: Duration,
    ) -> Result<(), ProviderError> {
        let (client, base_url) = self.build_client(policy).await?;
        self.shutdown_vm_and_wait_with_client(&client, &base_url, node, vmid, timeout)
            .await
    }

    pub async fn shutdown_vm_and_wait_pinned(
        &self,
        parsed: Url,
        addrs: &[SocketAddr],
        node: &str,
        vmid: u32,
        timeout: Duration,
    ) -> Result<(), ProviderError> {
        let (client, base_url) = build_pinned_https_client_with_addrs(
            parsed,
            addrs,
            self.endpoint.ca_pem.as_deref(),
            self.endpoint.tls_fingerprint_sha256.as_deref(),
        )?;
        self.shutdown_vm_and_wait_with_client(&client, &base_url, node, vmid, timeout)
            .await
    }

    async fn shutdown_vm_and_wait_with_client(
        &self,
        client: &Client,
        base_url: &Url,
        node: &str,
        vmid: u32,
        timeout: Duration,
    ) -> Result<(), ProviderError> {
        let auth = self.auth_header();
        let shutdown_url = join_api_path(
            base_url,
            &format!("/api2/json/nodes/{node}/qemu/{vmid}/status/shutdown"),
        )?;
        let resp = client
            .post(shutdown_url)
            .header(reqwest::header::AUTHORIZATION, &auth)
            .send()
            .await
            .map_err(|e| ProviderError::Http(sanitize_reqwest_error(&e)))?;
        if !resp.status().is_success() {
            return Err(ProviderError::ApiError {
                status: resp.status().as_u16(),
                message: format!("vm shutdown failed for {node}/{vmid}"),
            });
        }

        let status_url = join_api_path(
            base_url,
            &format!("/api2/json/nodes/{node}/qemu/{vmid}/status/current"),
        )?;
        let deadline = Instant::now() + timeout;
        loop {
            let st_resp = client
                .get(status_url.clone())
                .header(reqwest::header::AUTHORIZATION, &auth)
                .send()
                .await
                .map_err(|e| ProviderError::Http(sanitize_reqwest_error(&e)))?;
            if !st_resp.status().is_success() {
                return Err(ProviderError::ApiError {
                    status: st_resp.status().as_u16(),
                    message: format!("vm status poll failed for {node}/{vmid}"),
                });
            }
            let st_json: Value = st_resp
                .json()
                .await
                .map_err(|e| ProviderError::Http(sanitize_reqwest_error(&e)))?;
            if st_json
                .get("data")
                .and_then(|v| v.get("status"))
                .and_then(|v| v.as_str())
                == Some("stopped")
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ProviderError::ApiError {
                    status: 504,
                    message: format!("timed out waiting for vm {node}/{vmid} to stop"),
                });
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    pub async fn start_vm(
        &self,
        policy: &SsrfPolicy,
        node: &str,
        vmid: u32,
    ) -> Result<(), ProviderError> {
        let (client, base_url) = self.build_client(policy).await?;
        self.start_vm_with_client(&client, &base_url, node, vmid).await
    }

    pub async fn start_vm_pinned(
        &self,
        parsed: Url,
        addrs: &[SocketAddr],
        node: &str,
        vmid: u32,
    ) -> Result<(), ProviderError> {
        let (client, base_url) = build_pinned_https_client_with_addrs(
            parsed,
            addrs,
            self.endpoint.ca_pem.as_deref(),
            self.endpoint.tls_fingerprint_sha256.as_deref(),
        )?;
        self.start_vm_with_client(&client, &base_url, node, vmid).await
    }

    async fn start_vm_with_client(
        &self,
        client: &Client,
        base_url: &Url,
        node: &str,
        vmid: u32,
    ) -> Result<(), ProviderError> {
        let auth = self.auth_header();
        let start_url = join_api_path(
            base_url,
            &format!("/api2/json/nodes/{node}/qemu/{vmid}/status/start"),
        )?;
        let resp = client
            .post(start_url)
            .header(reqwest::header::AUTHORIZATION, &auth)
            .send()
            .await
            .map_err(|e| ProviderError::Http(sanitize_reqwest_error(&e)))?;
        if !resp.status().is_success() {
            return Err(ProviderError::ApiError {
                status: resp.status().as_u16(),
                message: format!("vm start failed for {node}/{vmid}"),
            });
        }
        Ok(())
    }
}

fn join_api_path(base: &Url, path_and_query: &str) -> Result<Url, ProviderError> {
    base.join(path_and_query)
        .map_err(|e| ProviderError::InvalidProxmoxConfig(format!("invalid api path: {e}")))
}

fn sanitize_reqwest_error(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        return "request timed out".to_string();
    }
    if err.is_connect() {
        return "connection failed".to_string();
    }
    if err.is_redirect() {
        return "redirect forbidden".to_string();
    }
    "upstream http request failed".to_string()
}
