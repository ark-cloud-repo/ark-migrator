use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use migrator_core::{
    sha256_file, CheckpointStore, DiskMigrationSpec, MigrationJob, MigrationState, MigratorError,
    SourceProvider,
};
use nbd_streamer::{
    upload_file_to_cdi, verify_target_sha256, CdiUploadConfig, ChunkedStreamer, FileBlockBackend,
    LiveStreamProgress, NbdEndpointConfig, NbdTransport, StreamConfig, TcpNbdBlockSource,
    DEFAULT_CHUNK_SIZE,
};
use providers::proxmox_client::{
    DiscoveredProxmoxVm, ProxmoxApiClient, ProxmoxEndpoint, SecretToken,
};
use providers::ssrf::{validate_ip, SsrfPolicy};
use url::Url;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, OwnedMutexGuard, RwLock};
use virt_v2v_injector::{execute_plan, GuestOsFamily, VirtV2VPlan};

static JOB_SEQ: AtomicU64 = AtomicU64::new(1);
static SYNC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct ServerConfig {
    pub auth_token: Option<String>,
    pub allow_unauthenticated: bool,
    pub scratch_dir: PathBuf,
    pub ssrf_policy: SsrfPolicy,
    pub cdi_upload_allowed_hosts: Vec<String>,
    pub allow_local_file_sources: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            auth_token: None,
            allow_unauthenticated: false,
            scratch_dir: PathBuf::new(),
            ssrf_policy: SsrfPolicy::default(),
            cdi_upload_allowed_hosts: default_cdi_upload_allowed_hosts(),
            allow_local_file_sources: false,
        }
    }
}

pub fn default_cdi_upload_allowed_hosts() -> Vec<String> {
    vec![
        "cdi-uploadproxy.cdi.svc".to_string(),
        "cdi-uploadproxy.cdi.svc.cluster.local".to_string(),
    ]
}

pub fn validate_cdi_upload_url(raw_url: &str, allowed_hosts: &[String]) -> Result<Url, String> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|_| "invalid cdi upload url".to_string())?;
    if parsed.scheme() != "https" {
        return Err("cdi upload url must use https scheme".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("embedded credentials in cdi upload url are forbidden".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("query and fragment components in cdi upload url are forbidden".to_string());
    }
    let host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .ok_or_else(|| "cdi upload url missing host".to_string())?;
    let allowed = allowed_hosts
        .iter()
        .any(|item| item.trim().eq_ignore_ascii_case(&host));
    if !allowed {
        return Err(format!("cdi upload host {host} is not in allowed hosts"));
    }
    if !parsed.path().starts_with("/v1beta1/upload") {
        return Err("cdi upload url path must start with /v1beta1/upload".to_string());
    }
    Ok(parsed)
}

pub fn sanitize_endpoint_url(raw: &str) -> Result<String, String> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "invalid endpoint url".to_string())?;
    if parsed.scheme() != "https" {
        return Err("endpoint url must use https scheme".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("embedded credentials in endpoint url are forbidden".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("query and fragment components in endpoint url are forbidden".to_string());
    }
    if parsed.host_str().map(str::trim).unwrap_or("").is_empty() {
        return Err("endpoint url missing host".to_string());
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn validate_disk_source_uri(raw: &str, allow_local_file_sources: bool) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("disk source_uri is required".to_string());
    }
    if trimmed.starts_with("nbds://") || trimmed.starts_with("nbds+unix://") {
        return Err(
            "nbds:// (NBD STARTTLS) is not yet supported; refusing plaintext fallback".to_string(),
        );
    }
    if trimmed.starts_with("nbd://") {
        let cfg = NbdEndpointConfig::from_uri(trimmed).map_err(|e| e.to_string())?;
        if cfg.tls_enabled {
            return Err(
                "nbds:// (NBD STARTTLS) is not yet supported; refusing plaintext fallback"
                    .to_string(),
            );
        }
        if !matches!(cfg.transport, NbdTransport::Tcp { .. }) {
            return Err("source_uri must use TCP nbd:// transport".to_string());
        }
        return Ok(trimmed.to_string());
    }
    if allow_local_file_sources
        && !trimmed.contains("://")
        && !trimmed.contains('?')
        && !trimmed.contains('#')
        && !trimmed.contains('@')
        && std::path::Path::new(trimmed).is_file()
    {
        return Ok(trimmed.to_string());
    }
    Err("source_uri must be a valid nbd:// URI".to_string())
}

fn non_empty_trimmed(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn resolve_proxmox_endpoint(
    req_endpoint_url: Option<&str>,
    req_node_name: Option<&str>,
    req_token_id: Option<&str>,
    req_token_secret: Option<&str>,
    req_ca_pem: Option<&str>,
    req_tls_fp: Option<&str>,
    allow_private_lan: bool,
) -> Result<ProxmoxEndpoint, (StatusCode, String)> {
    let tid_opt = non_empty_trimmed(req_token_id);
    let tsec_opt = non_empty_trimmed(req_token_secret);
    let ep_opt = non_empty_trimmed(req_endpoint_url);
    let ca_opt = non_empty_trimmed(req_ca_pem);
    let fp_opt = non_empty_trimmed(req_tls_fp);
    let node_opt = non_empty_trimmed(req_node_name);

    match (tid_opt, tsec_opt) {
        (Some(token_id), Some(token_secret)) => {
            let raw_ep = ep_opt.ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "endpoint_url is required for proxmox requests".to_string(),
                )
            })?;
            let endpoint_url = sanitize_endpoint_url(&raw_ep)
                .map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
            Ok(ProxmoxEndpoint {
                endpoint_url,
                node_name: node_opt,
                token_id,
                token_secret: SecretToken::new(token_secret),
                ca_pem: ca_opt,
                tls_fingerprint_sha256: fp_opt,
                allow_private_lan,
            })
        }
        (Some(_), None) | (None, Some(_)) => Err((
            StatusCode::BAD_REQUEST,
            "both proxmox token_id and token_secret are required".to_string(),
        )),
        (None, None) => {
            let token_id = env_non_empty("PVE_API_TOKEN_ID").ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "proxmox token_id and token_secret are required".to_string(),
                )
            })?;
            let token_secret = env_non_empty("PVE_API_TOKEN_SECRET").ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "proxmox token_id and token_secret are required".to_string(),
                )
            })?;
            let raw_env_ep = env_non_empty("PVE_ENDPOINT_URL").ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "stored proxmox credentials require PVE_ENDPOINT_URL".to_string(),
                )
            })?;
            let pinned_ep = sanitize_endpoint_url(&raw_env_ep)
                .map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
            let pinned_ca = env_non_empty("PVE_CA_PEM");
            let pinned_fp = env_non_empty("PVE_TLS_FINGERPRINT_SHA256");

            if let Some(caller_ep) = ep_opt {
                let norm_caller = sanitize_endpoint_url(&caller_ep)
                    .map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
                if norm_caller != pinned_ep {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "stored proxmox credentials cannot be combined with caller-supplied endpoint or TLS trust overrides".to_string(),
                    ));
                }
            }
            if let Some(caller_ca) = ca_opt {
                if pinned_ca.as_deref() != Some(caller_ca.as_str()) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "stored proxmox credentials cannot be combined with caller-supplied endpoint or TLS trust overrides".to_string(),
                    ));
                }
            }
            if let Some(caller_fp) = fp_opt {
                if !pinned_fp
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(&caller_fp))
                {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "stored proxmox credentials cannot be combined with caller-supplied endpoint or TLS trust overrides".to_string(),
                    ));
                }
            }
            Ok(ProxmoxEndpoint {
                endpoint_url: pinned_ep,
                node_name: node_opt,
                token_id,
                token_secret: SecretToken::new(token_secret),
                ca_pem: pinned_ca,
                tls_fingerprint_sha256: pinned_fp,
                allow_private_lan,
            })
        }
    }
}

fn validate_safe_job_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.contains('/')
        || id.contains('\\')
        || id.contains("..")
        || id.starts_with('.')
    {
        return Err(format!("invalid job id {id}"));
    }
    Ok(())
}

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<RwLock<CheckpointStore>>,
    pub config: Arc<ServerConfig>,
    pub live_progress: Arc<RwLock<HashMap<String, Vec<Arc<LiveStreamProgress>>>>>,
    pub job_locks: Arc<RwLock<HashMap<String, Arc<Mutex<()>>>>>,
    pub cancelled_jobs: Arc<RwLock<HashSet<String>>>,
}

impl AppState {
    async fn job_mutex(&self, id: &str) -> Arc<Mutex<()>> {
        let mut map = self.job_locks.write().await;
        Arc::clone(map.entry(id.to_string()).or_insert_with(|| Arc::new(Mutex::new(()))))
    }

    async fn try_lock_job(&self, id: &str) -> Result<OwnedMutexGuard<()>, Response> {
        let mu = self.job_mutex(id).await;
        mu.try_lock_owned().map_err(|_| {
            json_error(
                StatusCode::CONFLICT,
                "migration job operation already in progress",
            )
        })
    }

    async fn lock_job(&self, id: &str) -> OwnedMutexGuard<()> {
        let mu = self.job_mutex(id).await;
        mu.lock_owned().await
    }
}

#[derive(Debug, Deserialize)]
pub struct DiscoverRequest {
    #[serde(default)]
    pub provider: Option<SourceProvider>,
    #[serde(default)]
    pub endpoint_url: String,
    pub node_name: Option<String>,
    pub token_id: Option<String>,
    pub token_secret: Option<String>,
    pub ca_pem: Option<String>,
    pub tls_fingerprint_sha256: Option<String>,
    #[serde(default)]
    pub allow_private_lan: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiDiscoveredDisk {
    pub disk_id: String,
    pub storage: String,
    pub volume_id: String,
    pub size_bytes: u64,
    pub format: String,
    pub bootable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiDiscoveredNic {
    pub interface_name: String,
    pub model: String,
    pub mac_address: String,
    pub source_network: String,
    pub vlan_id: u32,
    pub detected_ips: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiDiscoveredVm {
    pub source_vm_id: String,
    pub name: String,
    pub node_name: String,
    pub power_state: String,
    pub vcpu: u32,
    pub memory_mib: u64,
    pub guest_os: String,
    pub firmware: String,
    pub disks: Vec<ApiDiscoveredDisk>,
    pub nics: Vec<ApiDiscoveredNic>,
}

impl From<DiscoveredProxmoxVm> for ApiDiscoveredVm {
    fn from(vm: DiscoveredProxmoxVm) -> Self {
        let guest_os = match vm.config.ostype.as_deref().map(str::to_ascii_lowercase) {
            Some(os) if os.starts_with("win") => "windows".to_string(),
            Some(os) if !os.is_empty() => "linux".to_string(),
            _ => String::new(),
        };
        let firmware = vm.config.bios.unwrap_or_else(|| "seabios".to_string());
        let disks = vm
            .config
            .disks
            .into_iter()
            .enumerate()
            .map(|(idx, d)| ApiDiscoveredDisk {
                disk_id: d.interface,
                storage: d.storage,
                volume_id: d.volume_id,
                size_bytes: d.size_bytes,
                format: d.format.unwrap_or_else(|| "raw".to_string()),
                bootable: idx == 0,
            })
            .collect();
        let nics = vm
            .config
            .nics
            .into_iter()
            .map(|n| ApiDiscoveredNic {
                interface_name: n.interface,
                model: n.model,
                mac_address: n.mac_address,
                source_network: n.bridge,
                vlan_id: n.vlan_id.unwrap_or(0),
                detected_ips: Vec::new(),
            })
            .collect();
        Self {
            source_vm_id: vm.vm_id.to_string(),
            name: vm.name,
            node_name: vm.node,
            power_state: vm.status,
            vcpu: vm.config.cores,
            memory_mib: vm.config.memory_mib,
            guest_os,
            firmware,
            disks,
            nics,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DiscoverResponse {
    pub vms: Vec<ApiDiscoveredVm>,
}

#[derive(Debug, Deserialize)]
pub struct CreateMigrationRequest {
    pub id: Option<String>,
    pub name: String,
    pub tenant_id: String,
    pub provider: SourceProvider,
    #[serde(default)]
    pub disks: Vec<DiskMigrationSpec>,
    #[serde(default)]
    pub nbd_pull_uris: Vec<String>,
    #[serde(default)]
    pub allow_private_lan: bool,
    pub source_endpoint: Option<String>,
    pub source_node: Option<String>,
    pub source_vm_id: Option<String>,
    #[serde(default)]
    pub vcpu: u32,
    #[serde(default)]
    pub memory_mib: u64,
    pub target_storage_pool: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct CutoverRequest {
    pub endpoint_url: Option<String>,
    pub node_name: Option<String>,
    pub vm_id: Option<u32>,
    pub token_id: Option<String>,
    pub token_secret: Option<String>,
    pub ca_pem: Option<String>,
    pub tls_fingerprint_sha256: Option<String>,
    #[serde(default)]
    pub allow_private_lan: bool,
    #[serde(default)]
    pub skip_virtio_inject: bool,
    pub guest_os: Option<GuestOsFamily>,
    pub virtio_win_iso: Option<PathBuf>,
    pub cdi_upload_url: Option<String>,
    pub cdi_upload_token: Option<String>,
    pub cdi_ca_pem: Option<String>,
    pub cdi_tls_fingerprint_sha256: Option<String>,
    #[serde(default)]
    pub nbd_pull_uris: Vec<String>,
    #[serde(default)]
    pub shutdown_timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct MarkBootedRequest {
    pub target_workload_id: Option<String>,
    pub cutover_revision_id: Option<String>,
    #[serde(default = "default_true")]
    pub success: bool,
    pub error_message: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, Default)]
pub struct RollbackRequest {
    pub endpoint_url: Option<String>,
    pub node_name: Option<String>,
    pub vm_id: Option<u32>,
    pub token_id: Option<String>,
    pub token_secret: Option<String>,
    pub ca_pem: Option<String>,
    pub tls_fingerprint_sha256: Option<String>,
    #[serde(default)]
    pub allow_private_lan: bool,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

fn map_error(err: MigratorError) -> Response {
    let status = match &err {
        MigratorError::CheckpointNotFound(_) => StatusCode::NOT_FOUND,
        MigratorError::InvalidJobId(_) => StatusCode::BAD_REQUEST,
        MigratorError::InvalidTransition { .. }
        | MigratorError::MissingPrerequisite { .. }
        | MigratorError::RollbackUnsafe => StatusCode::CONFLICT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(ErrorResponse {
            error: err.to_string(),
        }),
    )
        .into_response()
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorResponse {
            error: msg.into(),
        }),
    )
        .into_response()
}

pub fn build_router(store: CheckpointStore) -> Router {
    let cfg = ServerConfig {
        allow_unauthenticated: true,
        allow_local_file_sources: true,
        scratch_dir: store.dir().join("scratch"),
        ..ServerConfig::default()
    };
    build_router_with_config(store, cfg)
}

pub fn build_router_with_config(store: CheckpointStore, config: ServerConfig) -> Router {
    let state = AppState {
        store: Arc::new(RwLock::new(store)),
        config: Arc::new(config),
        live_progress: Arc::new(RwLock::new(HashMap::new())),
        job_locks: Arc::new(RwLock::new(HashMap::new())),
        cancelled_jobs: Arc::new(RwLock::new(HashSet::new())),
    };

    let api = Router::new()
        .route("/discover", post(discover_vms))
        .route("/migrations", post(create_migration).get(list_migrations))
        .route("/migrations/:id", get(get_migration))
        .route("/migrations/:id/cutover", post(cutover_migration))
        .route("/migrations/:id/mark-booted", post(mark_booted))
        .route("/migrations/:id/rollback", post(rollback_migration))
        .route_layer(middleware::from_fn_with_state(state.clone(), bearer_auth));

    Router::new()
        .route("/healthz", get(healthz))
        .nest("/api/v1", api)
        .with_state(state)
}

pub async fn serve(listen: SocketAddr, checkpoint_dir: PathBuf) -> Result<(), String> {
    let cfg = ServerConfig {
        allow_unauthenticated: false,
        auth_token: std::env::var("MIGRATOR_AUTH_TOKEN").ok(),
        scratch_dir: checkpoint_dir.join("scratch"),
        ssrf_policy: SsrfPolicy::default(),
        ..ServerConfig::default()
    };
    serve_with_config(listen, checkpoint_dir, cfg).await
}

pub async fn serve_with_config(
    listen: SocketAddr,
    checkpoint_dir: PathBuf,
    config: ServerConfig,
) -> Result<(), String> {
    if !config.allow_unauthenticated
        && config
            .auth_token
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return Err(
            "MIGRATOR_AUTH_TOKEN is required (or pass --allow-unauthenticated for tests)"
                .to_string(),
        );
    }
    std::fs::create_dir_all(&config.scratch_dir).map_err(|e| e.to_string())?;
    let store = CheckpointStore::new(&checkpoint_dir).map_err(|e| e.to_string())?;
    let router = build_router_with_config(store, config);
    let listener = TcpListener::bind(listen).await.map_err(|e| e.to_string())?;
    axum::serve(listener, router).await.map_err(|e| e.to_string())
}

async fn bearer_auth(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if state.config.allow_unauthenticated {
        return next.run(req).await;
    }
    let Some(expected) = state
        .config
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return json_error(StatusCode::SERVICE_UNAVAILABLE, "migrator auth token not configured");
    };

    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v: &HeaderValue| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim);

    let Some(token) = provided else {
        return json_error(StatusCode::UNAUTHORIZED, "missing bearer token");
    };

    if token.len() != expected.len() || !bool::from(token.as_bytes().ct_eq(expected.as_bytes())) {
        return json_error(StatusCode::UNAUTHORIZED, "invalid bearer token");
    }

    next.run(req).await
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "ark-migrator",
    })
}

async fn discover_vms(
    State(state): State<AppState>,
    Json(req): Json<DiscoverRequest>,
) -> Response {
    if let Some(p) = req.provider {
        if p != SourceProvider::Proxmox {
            return json_error(
                StatusCode::BAD_REQUEST,
                "source VM discovery currently supports proxmox only",
            );
        }
    }
    let endpoint = match resolve_proxmox_endpoint(
        Some(req.endpoint_url.as_str()),
        req.node_name.as_deref(),
        req.token_id.as_deref(),
        req.token_secret.as_deref(),
        req.ca_pem.as_deref(),
        req.tls_fingerprint_sha256.as_deref(),
        req.allow_private_lan,
    ) {
        Ok(ep) => ep,
        Err((status, msg)) => return json_error(status, msg),
    };

    let client = ProxmoxApiClient::new(endpoint);

    match client.discover_vms(&state.config.ssrf_policy).await {
        Ok(vms) => {
            let api_vms: Vec<ApiDiscoveredVm> = vms.into_iter().map(Into::into).collect();
            (StatusCode::OK, Json(DiscoverResponse { vms: api_vms })).into_response()
        }
        Err(providers::ProviderError::SsrfBlocked(msg)) => json_error(StatusCode::FORBIDDEN, msg),
        Err(err) => json_error(StatusCode::BAD_GATEWAY, err.to_string()),
    }
}

async fn create_migration(
    State(state): State<AppState>,
    Json(req): Json<CreateMigrationRequest>,
) -> Response {
    if req.name.trim().is_empty() || req.tenant_id.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "name and tenant_id are required");
    }
    if req.provider != SourceProvider::Proxmox && req.provider != SourceProvider::Nbd {
        return json_error(
            StatusCode::BAD_REQUEST,
            "warm-migrator server supports proxmox and nbd providers only",
        );
    }

    let id = req.id.unwrap_or_else(|| {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("mig-{ts}-{seq}")
    });
    if let Err(msg) = validate_safe_job_id(&id) {
        return json_error(StatusCode::BAD_REQUEST, msg);
    }

    let sanitized_endpoint = match non_empty_trimmed(req.source_endpoint.as_deref()) {
        Some(raw) => match sanitize_endpoint_url(&raw) {
            Ok(ep) => Some(ep),
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
        },
        None => None,
    };
    let source_node = non_empty_trimmed(req.source_node.as_deref());
    let source_vm_id = non_empty_trimmed(req.source_vm_id.as_deref());

    if req.provider == SourceProvider::Proxmox {
        if sanitized_endpoint.is_none() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "source_endpoint is required for proxmox migrations",
            );
        }
        if source_node.is_none() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "source_node is required for proxmox migrations",
            );
        }
        let valid_vmid = source_vm_id
            .as_deref()
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|v| v > 0);
        if !valid_vmid {
            return json_error(
                StatusCode::BAD_REQUEST,
                "numeric source_vm_id is required for proxmox migrations",
            );
        }
    }

    let mut disks = req.disks;
    if disks.is_empty() && !req.nbd_pull_uris.is_empty() {
        for (idx, uri) in req.nbd_pull_uris.iter().enumerate() {
            disks.push(DiskMigrationSpec {
                disk_id: format!("disk-{idx}"),
                source_uri: uri.clone(),
                target_uri: String::new(),
                size_bytes: 0,
                expected_sha256: None,
                transferred_bytes: 0,
                extents: Vec::new(),
                scanned_bytes: 0,
                zero_chunks_skipped: 0,
                sha256_checksum: None,
                target_datavolume: None,
            });
        }
    } else if !disks.is_empty() && !req.nbd_pull_uris.is_empty() {
        if req.nbd_pull_uris.len() != disks.len() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "nbd_pull_uris length must match disks length",
            );
        }
        for (disk, uri) in disks.iter_mut().zip(req.nbd_pull_uris.iter()) {
            let trimmed_uri = uri.trim();
            if disk.source_uri.trim().is_empty() {
                disk.source_uri = trimmed_uri.to_string();
            } else if disk.source_uri.trim() != trimmed_uri {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "disk source_uri conflicts with nbd_pull_uris",
                );
            }
        }
    }

    if disks.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "at least one disk source is required");
    }
    if disks.len() > 1 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "multi-disk migration is not yet supported",
        );
    }

    for (idx, disk) in disks.iter_mut().enumerate() {
        let validated = match validate_disk_source_uri(
            &disk.source_uri,
            state.config.allow_local_file_sources,
        ) {
            Ok(uri) => uri,
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
        };
        disk.source_uri = validated;
        disk.target_uri = state
            .config
            .scratch_dir
            .join(format!("{id}-disk-{idx}.raw"))
            .to_string_lossy()
            .into_owned();
    }

    let mut job = MigrationJob::new(id.clone(), req.name, req.tenant_id, req.provider, disks);
    job.source_endpoint = sanitized_endpoint;
    job.source_node = source_node;
    job.source_vm_id = source_vm_id;
    job.vcpu = req.vcpu;
    job.memory_mib = req.memory_mib;
    job.target_storage_pool = req.target_storage_pool;

    {
        let store = state.store.write().await;
        if let Err(err) = store.save(&job) {
            return map_error(err);
        }
    }

    let mut counters = Vec::with_capacity(job.disks.len());
    let streamers: Vec<ChunkedStreamer> = job
        .disks
        .iter()
        .map(|_| {
            let s = ChunkedStreamer::new(StreamConfig::default()).unwrap();
            counters.push(s.live_progress());
            s
        })
        .collect();
    state.live_progress.write().await.insert(id.clone(), counters);
    let state_bg = state.clone();
    let allow_lan = req.allow_private_lan;
    tokio::spawn(async move {
        run_initial_sync_job(state_bg, id, streamers, allow_lan).await;
    });

    (StatusCode::CREATED, Json(job)).into_response()
}

async fn run_initial_sync_job(
    state: AppState,
    job_id: String,
    streamers: Vec<ChunkedStreamer>,
    allow_private_lan: bool,
) {
    let mut job = {
        let _guard = state.lock_job(&job_id).await;
        if state.cancelled_jobs.read().await.contains(&job_id) {
            return;
        }
        let store = state.store.write().await;
        let mut loaded = match store.load(&job_id) {
            Ok(j) => j,
            Err(_) => return,
        };
        if loaded.transition_to(MigrationState::BaseCopy).is_err() {
            return;
        }
        if store.save(&loaded).is_err() {
            return;
        }
        loaded
    };

    let disk_count = job.disks.len();
    for idx in 0..disk_count {
        if state.cancelled_jobs.read().await.contains(&job_id) {
            let _guard = state.lock_job(&job_id).await;
            cleanup_scratch_files(&state.config.scratch_dir, &job);
            return;
        }
        let src_uri = job.disks[idx].source_uri.clone();
        let target_path = if job.disks[idx].target_uri.trim().is_empty() {
            state
                .config
                .scratch_dir
                .join(format!("{job_id}-disk-{idx}.raw"))
        } else {
            PathBuf::from(&job.disks[idx].target_uri)
        };
        let streamer = &streamers[idx];
        let sync_res = sync_single_disk(
            &src_uri,
            &target_path,
            streamer,
            &state.config.ssrf_policy,
            allow_private_lan,
            state.config.allow_local_file_sources,
        )
        .await;
        match sync_res {
            Ok((size_bytes, stats)) => {
                let d = &mut job.disks[idx];
                d.target_uri = target_path.to_string_lossy().into_owned();
                d.size_bytes = size_bytes;
                d.scanned_bytes = stats.bytes_scanned;
                d.transferred_bytes = stats.bytes_transferred;
                d.zero_chunks_skipped = stats.zero_chunks_skipped;
                d.sha256_checksum = Some(stats.sha256_hex);
            }
            Err(err) => {
                let _guard = state.lock_job(&job_id).await;
                if state.cancelled_jobs.read().await.contains(&job_id) {
                    cleanup_scratch_files(&state.config.scratch_dir, &job);
                    return;
                }
                let store = state.store.write().await;
                if let Ok(mut current) = store.load(&job_id) {
                    if current.state != MigrationState::RolledBack {
                        let _ = current.fail_pre_cutover(err);
                        let _ = store.save(&current);
                    }
                }
                return;
            }
        }
    }

    let _guard = state.lock_job(&job_id).await;
    if state.cancelled_jobs.read().await.contains(&job_id) {
        cleanup_scratch_files(&state.config.scratch_dir, &job);
        return;
    }
    let store = state.store.write().await;
    let Ok(current) = store.load(&job_id) else {
        return;
    };
    if current.state == MigrationState::RolledBack || current.state != MigrationState::BaseCopy {
        cleanup_scratch_files(&state.config.scratch_dir, &current);
        return;
    }
    if job.transition_to(MigrationState::DeltaSync).is_ok() {
        let _ = store.save(&job);
    }
}

async fn sync_single_disk(
    src_uri: &str,
    target_path: &std::path::Path,
    streamer: &ChunkedStreamer,
    policy: &SsrfPolicy,
    allow_private_lan: bool,
    allow_local_file_sources: bool,
) -> Result<(u64, nbd_streamer::StreamStats), String> {
    let validated = validate_disk_source_uri(src_uri, allow_local_file_sources)?;
    let seq = SYNC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("disk.raw");
    let tmp_path = target_path.with_file_name(format!(
        "{file_name}.sync.tmp.{}.{}",
        std::process::id(),
        seq
    ));

    let res = async {
        let (size, stats) = if validated.starts_with("nbd://") {
            let cfg = NbdEndpointConfig::from_uri(&validated).map_err(|e| e.to_string())?;
            let (host, port) = match &cfg.transport {
                NbdTransport::Tcp { host, port } => (host.as_str(), *port),
                NbdTransport::Unix { .. } => {
                    return Err("unix NBD not supported in TCP sync path".to_string())
                }
            };
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| format!("nbd dns lookup failed: {e}"))?
                .collect();
            if addrs.is_empty() {
                return Err("nbd host resolved to zero addresses".to_string());
            }
            for addr in &addrs {
                validate_ip(addr.ip(), policy, allow_private_lan).map_err(|e| e.to_string())?;
            }
            let src = Arc::new(
                TcpNbdBlockSource::connect(&cfg, &addrs)
                    .await
                    .map_err(|e| e.to_string())?,
            );
            let size = nbd_streamer::BlockSource::size_bytes(src.as_ref())
                .await
                .map_err(|e| e.to_string())?;
            let dst = Arc::new(
                FileBlockBackend::open_fresh_write(&tmp_path, Some(size))
                    .await
                    .map_err(|e| e.to_string())?,
            );
            let stats = streamer
                .stream_full(Arc::clone(&src), Arc::clone(&dst))
                .await
                .map_err(|e| e.to_string())?;
            let _ = src.disconnect().await;
            verify_target_sha256(dst.as_ref(), &stats.sha256_hex, DEFAULT_CHUNK_SIZE)
                .await
                .map_err(|e| e.to_string())?;
            drop(dst);
            (size, stats)
        } else {
            let src = Arc::new(
                FileBlockBackend::open_read_only(&validated)
                    .await
                    .map_err(|e| e.to_string())?,
            );
            let size = nbd_streamer::BlockSource::size_bytes(src.as_ref())
                .await
                .map_err(|e| e.to_string())?;
            let dst = Arc::new(
                FileBlockBackend::open_fresh_write(&tmp_path, Some(size))
                    .await
                    .map_err(|e| e.to_string())?,
            );
            let stats = streamer
                .stream_full(src, Arc::clone(&dst))
                .await
                .map_err(|e| e.to_string())?;
            verify_target_sha256(dst.as_ref(), &stats.sha256_hex, DEFAULT_CHUNK_SIZE)
                .await
                .map_err(|e| e.to_string())?;
            drop(dst);
            (size, stats)
        };
        tokio::fs::rename(&tmp_path, target_path)
            .await
            .map_err(|e| e.to_string())?;
        Ok((size, stats))
    }
    .await;

    if res.is_err() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
    }
    res
}

async fn apply_live_progress(state: &AppState, job: &mut MigrationJob) {
    let map = state.live_progress.read().await;
    if let Some(counters) = map.get(&job.id) {
        for (disk, counter) in job.disks.iter_mut().zip(counters.iter()) {
            let snap = counter.snapshot();
            if snap.bytes_scanned > disk.scanned_bytes {
                disk.scanned_bytes = snap.bytes_scanned;
            }
            if snap.bytes_transferred > disk.transferred_bytes {
                disk.transferred_bytes = snap.bytes_transferred;
            }
            if snap.zero_chunks_skipped > disk.zero_chunks_skipped {
                disk.zero_chunks_skipped = snap.zero_chunks_skipped;
            }
        }
    }
}

async fn list_migrations(State(state): State<AppState>) -> Response {
    let mut jobs = {
        let store = state.store.read().await;
        match store.list() {
            Ok(j) => j,
            Err(err) => return map_error(err),
        }
    };
    for job in &mut jobs {
        apply_live_progress(&state, job).await;
    }
    (StatusCode::OK, Json(jobs)).into_response()
}

async fn get_migration(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let mut job = {
        let store = state.store.read().await;
        match store.load(&id) {
            Ok(j) => j,
            Err(err) => return map_error(err),
        }
    };
    apply_live_progress(&state, &mut job).await;
    (StatusCode::OK, Json(job)).into_response()
}

async fn cutover_migration(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<CutoverRequest>,
) -> Response {
    let _guard = match state.try_lock_job(&id).await {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let mut job = {
        let store = state.store.read().await;
        match store.load(&id) {
            Ok(j) => j,
            Err(err) => return map_error(err),
        }
    };

    if job.state != MigrationState::DeltaSync {
        return json_error(
            StatusCode::CONFLICT,
            format!("job must be in delta_sync before cutover, currently {}", job.state),
        );
    }

    let mut validated_pull_uris = Vec::with_capacity(req.nbd_pull_uris.len());
    if !req.nbd_pull_uris.is_empty() {
        if req.nbd_pull_uris.len() != job.disks.len() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "nbd_pull_uris length must match disks length",
            );
        }
        for raw_uri in &req.nbd_pull_uris {
            match validate_disk_source_uri(raw_uri, state.config.allow_local_file_sources) {
                Ok(uri) => validated_pull_uris.push(uri),
                Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
            }
        }
    }

    let pve_target = if job.provider == SourceProvider::Proxmox {
        let Some(node) = non_empty_trimmed(req.node_name.as_deref())
            .or_else(|| non_empty_trimmed(job.source_node.as_deref()))
        else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "source_node is required before proxmox cutover",
            );
        };
        let Some(vm_id) = req
            .vm_id
            .filter(|v| *v > 0)
            .or_else(|| {
                job.source_vm_id
                    .as_deref()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|v| *v > 0)
            })
        else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "numeric source_vm_id is required before proxmox cutover",
            );
        };
        let ep_in = req.endpoint_url.as_deref().or(job.source_endpoint.as_deref());
        let pve_ep = match resolve_proxmox_endpoint(
            ep_in,
            Some(node.as_str()),
            req.token_id.as_deref(),
            req.token_secret.as_deref(),
            req.ca_pem.as_deref(),
            req.tls_fingerprint_sha256.as_deref(),
            req.allow_private_lan,
        ) {
            Ok(ep) => ep,
            Err((status, msg)) => return json_error(status, msg),
        };
        Some((ProxmoxApiClient::new(pve_ep), node, vm_id))
    } else {
        None
    };

    if let Err(err) = job.transition_to(MigrationState::CutoverQuiesce) {
        return map_error(err);
    }
    if let Err(err) = state.store.write().await.save(&job) {
        return map_error(err);
    }

    if let Some((pve, node, vm_id)) = pve_target {
        let timeout = Duration::from_secs(req.shutdown_timeout_secs.unwrap_or(120));
        if let Err(err) = pve
            .shutdown_vm_and_wait(&state.config.ssrf_policy, &node, vm_id, timeout)
            .await
        {
            let _ = job.fail_pre_cutover(err.to_string());
            let _ = state.store.write().await.save(&job);
            return json_error(StatusCode::BAD_GATEWAY, err.to_string());
        }
    }

    if !validated_pull_uris.is_empty() {
        let streamer = ChunkedStreamer::new(StreamConfig::default()).unwrap();
        for (idx, uri) in validated_pull_uris.iter().enumerate() {
            if let Some(disk) = job.disks.get_mut(idx) {
                let target_path = PathBuf::from(&disk.target_uri);
                match sync_single_disk(
                    uri,
                    &target_path,
                    &streamer,
                    &state.config.ssrf_policy,
                    req.allow_private_lan,
                    state.config.allow_local_file_sources,
                )
                .await
                {
                    Ok((size, stats)) => {
                        disk.size_bytes = size;
                        disk.scanned_bytes = stats.bytes_scanned;
                        disk.transferred_bytes = stats.bytes_transferred;
                        disk.zero_chunks_skipped = stats.zero_chunks_skipped;
                        disk.sha256_checksum = Some(stats.sha256_hex);
                    }
                    Err(err) => {
                        let _ = job.fail_pre_cutover(err.clone());
                        let _ = state.store.write().await.save(&job);
                        return json_error(StatusCode::BAD_GATEWAY, err);
                    }
                }
            }
        }
    }

    if let Err(err) = job.transition_to(MigrationState::VirtIOInject) {
        return map_error(err);
    }

    for disk in &mut job.disks {
        let disk_path = PathBuf::from(&disk.target_uri);
        if disk_path.is_file() {
            if !req.skip_virtio_inject {
                let plan = VirtV2VPlan {
                    disk_path: disk_path.clone(),
                    guest_os: req.guest_os.unwrap_or(GuestOsFamily::Linux),
                    virtio_win_iso: req.virtio_win_iso.clone(),
                    network_bridge: None,
                    output_dir: None,
                    root_device: None,
                    in_place: true,
                    verbose: false,
                    mac_bridges: Vec::new(),
                };
                if let Err(err) = execute_plan(&plan).await {
                    let _ = job.fail_pre_cutover(err.to_string());
                    let _ = state.store.write().await.save(&job);
                    return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
                }
                if let Ok(hex_sha) = sha256_file(&disk_path) {
                    disk.sha256_checksum = Some(hex_sha);
                }
            } else if let Some(expected) = disk.sha256_checksum.as_deref() {
                match sha256_file(&disk_path) {
                    Ok(actual) if actual.eq_ignore_ascii_case(expected) => {}
                    Ok(_) => {
                        let msg = "target disk checksum mismatch before upload".to_string();
                        let _ = job.fail_pre_cutover(msg.clone());
                        let _ = state.store.write().await.save(&job);
                        return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
                    }
                    Err(err) => {
                        let _ = job.fail_pre_cutover(err.to_string());
                        let _ = state.store.write().await.save(&job);
                        return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
                    }
                }
            }
        }
    }

    if let (Some(upload_url), Some(upload_token)) = (
        req.cdi_upload_url.as_deref().filter(|s| !s.trim().is_empty()),
        req.cdi_upload_token.as_deref().filter(|s| !s.trim().is_empty()),
    ) {
        if let Err(err) =
            validate_cdi_upload_url(upload_url, &state.config.cdi_upload_allowed_hosts)
        {
            let _ = job.fail_pre_cutover(err.clone());
            let _ = state.store.write().await.save(&job);
            return json_error(StatusCode::FORBIDDEN, err);
        }
        if let Some(first_disk) = job.disks.first() {
            let disk_path = PathBuf::from(&first_disk.target_uri);
            let cfg = CdiUploadConfig {
                upload_proxy_url: upload_url.to_string(),
                upload_token: upload_token.to_string(),
                ca_pem: req.cdi_ca_pem.clone(),
                tls_fingerprint_sha256: req.cdi_tls_fingerprint_sha256.clone(),
            };
            if let Err(err) = upload_file_to_cdi(&disk_path, &cfg).await {
                let _ = job.fail_pre_cutover(err.to_string());
                let _ = state.store.write().await.save(&job);
                return json_error(StatusCode::BAD_GATEWAY, err.to_string());
            }
        }
    }

    if let Err(err) = state.store.write().await.save(&job) {
        return map_error(err);
    }
    (StatusCode::OK, Json(job)).into_response()
}

async fn mark_booted(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<MarkBootedRequest>,
) -> Response {
    let _guard = match state.try_lock_job(&id).await {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let mut job = {
        let store = state.store.read().await;
        match store.load(&id) {
            Ok(j) => j,
            Err(err) => return map_error(err),
        }
    };

    if req.success {
        let wl = req.target_workload_id.unwrap_or_default();
        let rev = req.cutover_revision_id.unwrap_or_default();
        if let Err(err) = job.mark_booted(wl, rev) {
            return map_error(err);
        }
        cleanup_scratch_files(&state.config.scratch_dir, &job);
    } else {
        if job.state == MigrationState::VirtIOInject {
            if let Err(err) = job.transition_to(MigrationState::CutoverBoot) {
                return map_error(err);
            }
        }
        let reason = req
            .error_message
            .unwrap_or_else(|| "post-cutover target vm boot failed".to_string());
        if let Err(err) = job.fail(reason) {
            return map_error(err);
        }
    }

    if let Err(err) = state.store.write().await.save(&job) {
        return map_error(err);
    }
    (StatusCode::OK, Json(job)).into_response()
}

async fn rollback_migration(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<RollbackRequest>>,
) -> Response {
    let _guard = match state.try_lock_job(&id).await {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let mut job = {
        let store = state.store.read().await;
        match store.load(&id) {
            Ok(j) => j,
            Err(err) => return map_error(err),
        }
    };

    if !job.source_vm_untouched {
        return map_error(MigratorError::RollbackUnsafe);
    }

    let req = body.map(|Json(r)| r).unwrap_or_default();
    if job.provider == SourceProvider::Proxmox && job.has_visited(MigrationState::CutoverQuiesce) {
        let Some(node) = non_empty_trimmed(req.node_name.as_deref())
            .or_else(|| non_empty_trimmed(job.source_node.as_deref()))
        else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "source_node is required to restart quiesced proxmox vm on rollback",
            );
        };
        let Some(vm_id) = req
            .vm_id
            .filter(|v| *v > 0)
            .or_else(|| {
                job.source_vm_id
                    .as_deref()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|v| *v > 0)
            })
        else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "numeric source_vm_id is required to restart quiesced proxmox vm on rollback",
            );
        };
        let ep_in = req.endpoint_url.as_deref().or(job.source_endpoint.as_deref());
        let pve_ep = match resolve_proxmox_endpoint(
            ep_in,
            Some(node.as_str()),
            req.token_id.as_deref(),
            req.token_secret.as_deref(),
            req.ca_pem.as_deref(),
            req.tls_fingerprint_sha256.as_deref(),
            req.allow_private_lan,
        ) {
            Ok(ep) => ep,
            Err((status, msg)) => return json_error(status, msg),
        };
        let pve = ProxmoxApiClient::new(pve_ep);
        if let Err(err) = pve.start_vm(&state.config.ssrf_policy, &node, vm_id).await {
            return json_error(StatusCode::BAD_GATEWAY, err.to_string());
        }
    }

    state.cancelled_jobs.write().await.insert(id.clone());
    cleanup_scratch_files(&state.config.scratch_dir, &job);

    if let Err(err) = job.rollback() {
        return map_error(err);
    }
    if let Err(err) = state.store.write().await.save(&job) {
        return map_error(err);
    }
    state.live_progress.write().await.remove(&id);
    (StatusCode::OK, Json(job)).into_response()
}

fn cleanup_scratch_files(scratch_dir: &std::path::Path, job: &MigrationJob) {
    let prefix = format!("{}-disk-", job.id);
    if let Ok(entries) = std::fs::read_dir(scratch_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix))
            {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    for disk in &job.disks {
        let p = std::path::Path::new(&disk.target_uri);
        if p.starts_with(scratch_dir) && p.is_file() {
            let _ = std::fs::remove_file(p);
        }
    }
}
