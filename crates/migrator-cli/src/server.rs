use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use migrator_core::{
    CheckpointStore, DiskMigrationSpec, MigrationJob, MigratorError, SourceProvider,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<RwLock<CheckpointStore>>,
}

#[derive(Debug, Deserialize)]
pub struct CreateMigrationRequest {
    pub id: Option<String>,
    pub name: String,
    pub tenant_id: String,
    pub provider: SourceProvider,
    #[serde(default)]
    pub disks: Vec<DiskMigrationSpec>,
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

pub fn build_router(store: CheckpointStore) -> Router {
    let state = AppState {
        store: Arc::new(RwLock::new(store)),
    };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v1/migrations", post(create_migration).get(list_migrations))
        .route("/api/v1/migrations/:id", get(get_migration))
        .route("/api/v1/migrations/:id/rollback", post(rollback_migration))
        .with_state(state)
}

pub async fn serve(listen: SocketAddr, checkpoint_dir: std::path::PathBuf) -> Result<(), String> {
    let store = CheckpointStore::new(&checkpoint_dir).map_err(|e| e.to_string())?;
    let router = build_router(store);
    let listener = TcpListener::bind(listen).await.map_err(|e| e.to_string())?;
    axum::serve(listener, router).await.map_err(|e| e.to_string())
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "ark-migrator",
    })
}

async fn create_migration(
    State(state): State<AppState>,
    Json(req): Json<CreateMigrationRequest>,
) -> Response {
    if req.name.trim().is_empty() || req.tenant_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "name and tenant_id are required".to_string(),
            }),
        )
            .into_response();
    }

    let id = req.id.unwrap_or_else(|| {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("mig-{ts}-{seq}")
    });

    let job = MigrationJob::new(id, req.name, req.tenant_id, req.provider, req.disks);
    let store = state.store.write().await;
    if let Err(err) = store.save(&job) {
        return map_error(err);
    }
    (StatusCode::CREATED, Json(job)).into_response()
}

async fn list_migrations(State(state): State<AppState>) -> Response {
    let store = state.store.read().await;
    match store.list() {
        Ok(jobs) => (StatusCode::OK, Json(jobs)).into_response(),
        Err(err) => map_error(err),
    }
}

async fn get_migration(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let store = state.store.read().await;
    match store.load(&id) {
        Ok(job) => (StatusCode::OK, Json(job)).into_response(),
        Err(err) => map_error(err),
    }
}

async fn rollback_migration(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let store = state.store.write().await;
    let mut job = match store.load(&id) {
        Ok(j) => j,
        Err(err) => return map_error(err),
    };
    if let Err(err) = job.rollback() {
        return map_error(err);
    }
    if let Err(err) = store.save(&job) {
        return map_error(err);
    }
    (StatusCode::OK, Json(job)).into_response()
}
