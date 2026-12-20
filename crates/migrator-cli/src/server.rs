use std::collections::HashMap;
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
    upload_file_to_cdi, CdiUploadConfig, ChunkedStreamer, FileBlockBackend, LiveStreamProgress,
    NbdEndpointConfig, NbdTransport, StreamConfig, TcpNbdBlockSource,
};
use providers::proxmox_client::{
    DiscoveredProxmoxVm, ProxmoxApiClient, ProxmoxEndpoint, SecretToken,
};
use providers::ssrf::{validate_ip, SsrfPolicy};
use url::Url;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use virt_v2v_injector::{execute_plan, GuestOsFamily, VirtV2VPlan};

static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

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
        .map_err(|_| format!("invalid cdi upload url {raw_url}"))?;
    if parsed.scheme() != "https" {
        return Err("cdi upload url must use https scheme".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("embedded credentials in cdi upload url are forbidden".to_string());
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
}

#[derive(Debug, Deserialize)]
pub struct DiscoverRequest {
    pub endpoint_url: String,
    pub node_name: Option<String>,
    pub token_id: Option<String>,
    pub token_secret: Option<String>,
    pub ca_pem: Option<String>,
    pub tls_fingerprint_sha256: Option<String>,
    #[serde(default)]
    pub allow_private_lan: bool,
}

#[derive(Debug, Serialize)]
pub struct DiscoverResponse {
    pub vms: Vec<DiscoveredProxmoxVm>,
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
    let token_id = req
        .token_id
        .or_else(|| std::env::var("PVE_API_TOKEN_ID").ok())
        .unwrap_or_default();
    let token_secret = req
        .token_secret
        .or_else(|| std::env::var("PVE_API_TOKEN_SECRET").ok())
        .unwrap_or_default();
    if token_id.trim().is_empty() || token_secret.trim().is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "proxmox token_id and token_secret are required",
        );
    }

    let client = ProxmoxApiClient::new(ProxmoxEndpoint {
        endpoint_url: req.endpoint_url,
        node_name: req.node_name,
        token_id,
        token_secret: SecretToken::new(token_secret),
        ca_pem: req.ca_pem,
        tls_fingerprint_sha256: req.tls_fingerprint_sha256,
        allow_private_lan: req.allow_private_lan,
    });

    match client.discover_vms(&state.config.ssrf_policy).await {
        Ok(vms) => (StatusCode::OK, Json(DiscoverResponse { vms })).into_response(),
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

    let mut disks = req.disks;
    if disks.is_empty() && !req.nbd_pull_uris.is_empty() {
        for (idx, uri) in req.nbd_pull_uris.iter().enumerate() {
            disks.push(DiskMigrationSpec {
                disk_id: format!("disk-{idx}"),
                source_uri: uri.clone(),
                target_uri: state
                    .config
                    .scratch_dir
                    .join(format!("{id}-disk-{idx}.raw"))
                    .to_string_lossy()
                    .into_owned(),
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
    }

    for (idx, disk) in disks.iter_mut().enumerate() {
        disk.target_uri = state
            .config
            .scratch_dir
            .join(format!("{id}-disk-{idx}.raw"))
            .to_string_lossy()
            .into_owned();
    }

    let should_stream = disks.iter().any(|d| {
        d.source_uri.starts_with("nbd://")
            || d.source_uri.starts_with("nbds://")
            || (state.config.allow_local_file_sources
                && std::path::Path::new(&d.source_uri).is_file())
    });

    if !state.config.allow_local_file_sources
        && disks.iter().any(|d| {
            !d.source_uri.is_empty()
                && !d.source_uri.starts_with("nbd://")
                && !d.source_uri.starts_with("nbds://")
        })
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "non-nbd source_uri requires allow_local_file_sources",
        );
    }

    let mut job = MigrationJob::new(id.clone(), req.name, req.tenant_id, req.provider, disks);
    job.source_endpoint = req.source_endpoint;
    job.source_node = req.source_node;
    job.source_vm_id = req.source_vm_id;
    job.vcpu = req.vcpu;
    job.memory_mib = req.memory_mib;
    job.target_storage_pool = req.target_storage_pool;

    {
        let store = state.store.write().await;
        if let Err(err) = store.save(&job) {
            return map_error(err);
        }
    }

    if should_stream {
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
    }

    (StatusCode::CREATED, Json(job)).into_response()
}

async fn run_initial_sync_job(
    state: AppState,
    job_id: String,
    streamers: Vec<ChunkedStreamer>,
    allow_private_lan: bool,
) {
    let mut job = {
        let store = state.store.read().await;
        match store.load(&job_id) {
            Ok(j) => j,
            Err(_) => return,
        }
    };
    if job.transition_to(MigrationState::BaseCopy).is_err() {
        return;
    }
    if state.store.write().await.save(&job).is_err() {
        return;
    }

    let disk_count = job.disks.len();
    for idx in 0..disk_count {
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
                let _ = job.fail_pre_cutover(err);
                let _ = state.store.write().await.save(&job);
                return;
            }
        }
    }

    if job.transition_to(MigrationState::DeltaSync).is_ok() {
        let _ = state.store.write().await.save(&job);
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
    if src_uri.starts_with("nbd://") || src_uri.starts_with("nbds://") {
        let cfg = NbdEndpointConfig::from_uri(src_uri).map_err(|e| e.to_string())?;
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
            FileBlockBackend::open_read_write(target_path, true, Some(size))
                .await
                .map_err(|e| e.to_string())?,
        );
        let stats = streamer
            .stream_full(Arc::clone(&src), dst)
            .await
            .map_err(|e| e.to_string())?;
        let _ = src.disconnect().await;
        return Ok((size, stats));
    }

    if !allow_local_file_sources {
        return Err("local file sources are disabled".to_string());
    }
    let src = Arc::new(
        FileBlockBackend::open_read_only(src_uri)
            .await
            .map_err(|e| e.to_string())?,
    );
    let size = nbd_streamer::BlockSource::size_bytes(src.as_ref())
        .await
        .map_err(|e| e.to_string())?;
    let dst = Arc::new(
        FileBlockBackend::open_read_write(target_path, true, Some(size))
            .await
            .map_err(|e| e.to_string())?,
    );
    let stats = streamer
        .stream_full(src, dst)
        .await
        .map_err(|e| e.to_string())?;
    Ok((size, stats))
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

    if let Err(err) = job.transition_to(MigrationState::CutoverQuiesce) {
        return map_error(err);
    }
    if let Err(err) = state.store.write().await.save(&job) {
        return map_error(err);
    }

    if let (Some(endpoint_url), Some(node), Some(vm_id)) = (
        req.endpoint_url.as_deref(),
        req.node_name.as_deref().or(job.source_node.as_deref()),
        req.vm_id
            .or_else(|| job.source_vm_id.as_deref().and_then(|s| s.parse::<u32>().ok())),
    ) {
        let token_id = req
            .token_id
            .clone()
            .or_else(|| std::env::var("PVE_API_TOKEN_ID").ok())
            .unwrap_or_default();
        let token_secret = req
            .token_secret
            .clone()
            .or_else(|| std::env::var("PVE_API_TOKEN_SECRET").ok())
            .unwrap_or_default();
        if !token_id.trim().is_empty() && !token_secret.trim().is_empty() {
            let pve = ProxmoxApiClient::new(ProxmoxEndpoint {
                endpoint_url: endpoint_url.to_string(),
                node_name: Some(node.to_string()),
                token_id,
                token_secret: SecretToken::new(token_secret),
                ca_pem: req.ca_pem.clone(),
                tls_fingerprint_sha256: req.tls_fingerprint_sha256.clone(),
                allow_private_lan: req.allow_private_lan,
            });
            let timeout = Duration::from_secs(req.shutdown_timeout_secs.unwrap_or(120));
            if let Err(err) = pve
                .shutdown_vm_and_wait(&state.config.ssrf_policy, node, vm_id, timeout)
                .await
            {
                let _ = job.fail_pre_cutover(err.to_string());
                let _ = state.store.write().await.save(&job);
                return json_error(StatusCode::BAD_GATEWAY, err.to_string());
            }
        }
    }

    if !req.nbd_pull_uris.is_empty() {
        let streamer = ChunkedStreamer::new(StreamConfig::default()).unwrap();
        for (idx, uri) in req.nbd_pull_uris.iter().enumerate() {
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
            }
            if let Ok(hex_sha) = sha256_file(&disk_path) {
                disk.sha256_checksum = Some(hex_sha);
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

    cleanup_scratch_files(&state.config.scratch_dir, &job);

    if let Some(Json(req)) = body {
        if let (Some(endpoint_url), Some(node), Some(vm_id)) = (
            req.endpoint_url.as_deref(),
            req.node_name.as_deref().or(job.source_node.as_deref()),
            req.vm_id
                .or_else(|| job.source_vm_id.as_deref().and_then(|s| s.parse::<u32>().ok())),
        ) {
            let token_id = req
                .token_id
                .or_else(|| std::env::var("PVE_API_TOKEN_ID").ok())
                .unwrap_or_default();
            let token_secret = req
                .token_secret
                .or_else(|| std::env::var("PVE_API_TOKEN_SECRET").ok())
                .unwrap_or_default();
            if !token_id.trim().is_empty() && !token_secret.trim().is_empty() {
                let pve = ProxmoxApiClient::new(ProxmoxEndpoint {
                    endpoint_url: endpoint_url.to_string(),
                    node_name: Some(node.to_string()),
                    token_id,
                    token_secret: SecretToken::new(token_secret),
                    ca_pem: req.ca_pem,
                    tls_fingerprint_sha256: req.tls_fingerprint_sha256,
                    allow_private_lan: req.allow_private_lan,
                });
                if let Err(err) = pve.start_vm(&state.config.ssrf_policy, node, vm_id).await {
                    return json_error(StatusCode::BAD_GATEWAY, err.to_string());
                }
            }
        }
    }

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
