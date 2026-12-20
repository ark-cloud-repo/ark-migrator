use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use migrator_cli::server::{
    build_router_with_config, default_cdi_upload_allowed_hosts, serve_with_config,
    validate_cdi_upload_url, ServerConfig,
};
use migrator_core::{sha256_bytes, CheckpointStore, MigrationJob, MigrationState};
use providers::ssrf::SsrfPolicy;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ark_migrator_auth_test_{}_{}_{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

async fn send_http_auth(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let auth_line = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, resp_body.to_string())
}

#[tokio::test]
async fn serve_fails_closed_without_auth_token() {
    let dir = temp_dir("failclosed");
    let cfg = ServerConfig {
        auth_token: None,
        allow_unauthenticated: false,
        scratch_dir: dir.join("scratch"),
        ssrf_policy: SsrfPolicy::default(),
        ..ServerConfig::default()
    };
    let err = serve_with_config("127.0.0.1:0".parse().unwrap(), dir.join("ckpts"), cfg)
        .await
        .unwrap_err();
    assert!(err.contains("MIGRATOR_AUTH_TOKEN"));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bearer_auth_and_full_local_sync_cutover_mark_booted_flow() {
    let dir = temp_dir("flow");
    let ckpt_dir = dir.join("ckpts");
    let scratch_dir = dir.join("scratch");
    fs::create_dir_all(&scratch_dir).unwrap();
    let src_disk = dir.join("src.raw");
    let mut raw = vec![0u8; 8192];
    raw[0..4096].fill(0x77);
    fs::write(&src_disk, &raw).unwrap();
    let want_sha = sha256_bytes(&raw);

    let store = CheckpointStore::new(&ckpt_dir).unwrap();
    let cfg = ServerConfig {
        auth_token: Some("tok-phase7-test".to_string()),
        allow_unauthenticated: false,
        scratch_dir: scratch_dir.clone(),
        ssrf_policy: SsrfPolicy::default(),
        allow_local_file_sources: true,
        ..ServerConfig::default()
    };
    let router = build_router_with_config(store, cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let (code, _) = send_http_auth(addr, "GET", "/healthz", None, None).await;
    assert_eq!(code, 200);

    let (code, _) = send_http_auth(addr, "GET", "/api/v1/migrations", None, None).await;
    assert_eq!(code, 401);

    let (code, _) = send_http_auth(addr, "GET", "/api/v1/migrations", Some("wrong"), None).await;
    assert_eq!(code, 401);

    let create_body = json!({
        "id": "mig-e2e",
        "name": "tiny-vm",
        "tenant_id": "prod",
        "provider": "proxmox",
        "disks": [{
            "disk_id": "disk-0",
            "source_uri": src_disk.to_str().unwrap(),
            "target_uri": scratch_dir.join("mig-e2e-disk-0.raw").to_str().unwrap(),
            "size_bytes": 8192,
            "expected_sha256": null,
            "transferred_bytes": 0,
            "extents": []
        }]
    })
    .to_string();
    let (code, _) = send_http_auth(
        addr,
        "POST",
        "/api/v1/migrations",
        Some("tok-phase7-test"),
        Some(&create_body),
    )
    .await;
    assert_eq!(code, 201);

    let mut reached_delta = false;
    for _ in 0..50 {
        let (code, body) = send_http_auth(
            addr,
            "GET",
            "/api/v1/migrations/mig-e2e",
            Some("tok-phase7-test"),
            None,
        )
        .await;
        assert_eq!(code, 200);
        let job: MigrationJob = serde_json::from_str(&body).unwrap();
        if job.state == MigrationState::DeltaSync {
            assert!(job.ready_for_cutover);
            assert!(job.source_vm_untouched);
            assert_eq!(job.disks[0].sha256_checksum.as_deref(), Some(want_sha.as_str()));
            assert_eq!(job.disks[0].zero_chunks_skipped, 0);
            reached_delta = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(reached_delta, "job did not reach delta_sync");

    let cutover_body = json!({"skip_virtio_inject": true}).to_string();
    let (code, body) = send_http_auth(
        addr,
        "POST",
        "/api/v1/migrations/mig-e2e/cutover",
        Some("tok-phase7-test"),
        Some(&cutover_body),
    )
    .await;
    assert_eq!(code, 200, "cutover failed: {body}");
    let after_cutover: MigrationJob = serde_json::from_str(&body).unwrap();
    assert_eq!(after_cutover.state, MigrationState::VirtIOInject);
    assert!(after_cutover.source_vm_untouched);

    let mark_body = json!({
        "target_workload_id": "prod/tiny-vm",
        "cutover_revision_id": "rev-abc123",
        "success": true
    })
    .to_string();
    let (code, body) = send_http_auth(
        addr,
        "POST",
        "/api/v1/migrations/mig-e2e/mark-booted",
        Some("tok-phase7-test"),
        Some(&mark_body),
    )
    .await;
    assert_eq!(code, 200, "mark-booted failed: {body}");
    let done: MigrationJob = serde_json::from_str(&body).unwrap();
    assert_eq!(done.state, MigrationState::Completed);
    assert!(!done.source_vm_untouched);
    assert_eq!(done.target_workload_id.as_deref(), Some("prod/tiny-vm"));
    assert!(!scratch_dir.join("mig-e2e-disk-0.raw").exists());

    let (code, _) = send_http_auth(
        addr,
        "POST",
        "/api/v1/migrations/mig-e2e/rollback",
        Some("tok-phase7-test"),
        Some("{}"),
    )
    .await;
    assert_eq!(code, 409);

    let bad_discover = json!({
        "endpoint_url": "https://169.254.169.254:8006",
        "token_id": "id",
        "token_secret": "sec",
        "allow_private_lan": true
    })
    .to_string();
    let (code, err_body) = send_http_auth(
        addr,
        "POST",
        "/api/v1/discover",
        Some("tok-phase7-test"),
        Some(&bad_discover),
    )
    .await;
    assert_eq!(code, 403);
    let parsed: Value = serde_json::from_str(&err_body).unwrap();
    assert!(parsed["error"].as_str().unwrap().contains("blocked"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cdi_upload_allowlist_and_scratch_path_confinement() {
    let hosts = default_cdi_upload_allowed_hosts();
    assert!(validate_cdi_upload_url("https://cdi-uploadproxy.cdi.svc:443/v1beta1/upload", &hosts).is_ok());
    assert!(validate_cdi_upload_url("https://cdi-uploadproxy.cdi.svc.cluster.local/v1beta1/upload", &hosts).is_ok());
    assert!(validate_cdi_upload_url("http://cdi-uploadproxy.cdi.svc/v1beta1/upload", &hosts).is_err());
    assert!(validate_cdi_upload_url("https://evil.example.com/v1beta1/upload", &hosts).is_err());
    assert!(validate_cdi_upload_url("https://cdi-uploadproxy.cdi.svc/other", &hosts).is_err());
    assert!(validate_cdi_upload_url("https://u:p@cdi-uploadproxy.cdi.svc/v1beta1/upload", &hosts).is_err());

    let dir = temp_dir("confine");
    let scratch_dir = dir.join("scratch");
    fs::create_dir_all(&scratch_dir).unwrap();
    let store = CheckpointStore::new(dir.join("ckpts")).unwrap();
    let cfg = ServerConfig {
        auth_token: Some("tok-confine".to_string()),
        allow_unauthenticated: false,
        scratch_dir: scratch_dir.clone(),
        allow_local_file_sources: false,
        ..ServerConfig::default()
    };
    let router = build_router_with_config(store, cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let bad_file = json!({
        "id": "mig-local",
        "name": "local-vm",
        "tenant_id": "prod",
        "provider": "proxmox",
        "disks": [{
            "disk_id": "disk-0",
            "source_uri": "/etc/hosts",
            "target_uri": "/tmp/escape.raw",
            "size_bytes": 100,
            "expected_sha256": null,
            "transferred_bytes": 0,
            "extents": []
        }]
    })
    .to_string();
    let (code, _) = send_http_auth(addr, "POST", "/api/v1/migrations", Some("tok-confine"), Some(&bad_file)).await;
    assert_eq!(code, 400);

    let bad_id = json!({
        "id": "../escape",
        "name": "vm",
        "tenant_id": "prod",
        "provider": "proxmox",
        "disks": []
    })
    .to_string();
    let (code, _) = send_http_auth(addr, "POST", "/api/v1/migrations", Some("tok-confine"), Some(&bad_id)).await;
    assert_eq!(code, 400);

    let escape_target = json!({
        "id": "mig-confined",
        "name": "vm",
        "tenant_id": "prod",
        "provider": "proxmox",
        "disks": [{
            "disk_id": "disk-0",
            "source_uri": "",
            "target_uri": "/tmp/outside-scratch.raw",
            "size_bytes": 0,
            "expected_sha256": null,
            "transferred_bytes": 0,
            "extents": []
        }]
    })
    .to_string();
    let (code, body) = send_http_auth(addr, "POST", "/api/v1/migrations", Some("tok-confine"), Some(&escape_target)).await;
    assert_eq!(code, 201);
    let created: MigrationJob = serde_json::from_str(&body).unwrap();
    let expected_target = scratch_dir.join("mig-confined-disk-0.raw").to_string_lossy().into_owned();
    assert_eq!(created.disks[0].target_uri, expected_target);

    let _ = fs::remove_dir_all(&dir);
}
