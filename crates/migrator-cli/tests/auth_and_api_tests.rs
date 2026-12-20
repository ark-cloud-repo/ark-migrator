use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use migrator_cli::server::{
    build_router_with_config, default_cdi_upload_allowed_hosts, serve_with_config,
    validate_cdi_upload_url, ApiDiscoveredVm, ServerConfig,
};
use migrator_core::{sha256_bytes, CheckpointStore, MigrationJob, MigrationState, SourceProvider};
use nbd_streamer::{NbdEndpointConfig, TcpNbdBlockSource};
use providers::proxmox::{ProxmoxDisk, ProxmoxNic, ProxmoxVmConfig};
use providers::proxmox_client::DiscoveredProxmoxVm;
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
        "provider": "nbd",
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
        "provider": "nbd",
        "disks": [{
            "disk_id": "disk-0",
            "source_uri": "nbd://192.0.2.10:10809/disk0",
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

#[tokio::test]
async fn final_sync_overwrites_nonzero_chunk_with_zeroes_and_verifies_hash() {
    let dir = temp_dir("zero_overwrite");
    let ckpt_dir = dir.join("ckpts");
    let scratch_dir = dir.join("scratch");
    fs::create_dir_all(&scratch_dir).unwrap();
    let src_disk = dir.join("src.raw");
    let mut base = vec![0u8; 8192];
    base[0..4096].fill(0xAA);
    base[4096..8192].fill(0xBB);
    fs::write(&src_disk, &base).unwrap();

    let store = CheckpointStore::new(&ckpt_dir).unwrap();
    let cfg = ServerConfig {
        auth_token: Some("tok-zero".to_string()),
        allow_unauthenticated: false,
        scratch_dir: scratch_dir.clone(),
        allow_local_file_sources: true,
        ..ServerConfig::default()
    };
    let router = build_router_with_config(store, cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let create_body = json!({
        "id": "mig-zero",
        "name": "zero-vm",
        "tenant_id": "prod",
        "provider": "nbd",
        "disks": [{
            "disk_id": "disk-0",
            "source_uri": src_disk.to_str().unwrap(),
            "extents": []
        }]
    })
    .to_string();
    let (code, _) = send_http_auth(addr, "POST", "/api/v1/migrations", Some("tok-zero"), Some(&create_body)).await;
    assert_eq!(code, 201);

    let mut reached_delta = false;
    for _ in 0..50 {
        let (code, body) = send_http_auth(addr, "GET", "/api/v1/migrations/mig-zero", Some("tok-zero"), None).await;
        assert_eq!(code, 200);
        let job: MigrationJob = serde_json::from_str(&body).unwrap();
        if job.state == MigrationState::DeltaSync {
            reached_delta = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(reached_delta);

    let final_bytes = vec![0u8; 8192];
    fs::write(&src_disk, &final_bytes).unwrap();
    let want_sha = sha256_bytes(&final_bytes);

    let cutover_body = json!({
        "skip_virtio_inject": true,
        "nbd_pull_uris": [src_disk.to_str().unwrap()]
    })
    .to_string();
    let (code, body) = send_http_auth(
        addr,
        "POST",
        "/api/v1/migrations/mig-zero/cutover",
        Some("tok-zero"),
        Some(&cutover_body),
    )
    .await;
    assert_eq!(code, 200, "cutover failed: {body}");
    let after: MigrationJob = serde_json::from_str(&body).unwrap();
    assert_eq!(after.disks[0].sha256_checksum.as_deref(), Some(want_sha.as_str()));
    let actual_target = fs::read(scratch_dir.join("mig-zero-disk-0.raw")).unwrap();
    assert_eq!(actual_target, final_bytes);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rejects_nbds_multi_disk_secrets_and_unpinned_stored_creds() {
    let nbds_cfg = NbdEndpointConfig::from_uri("nbds://192.0.2.10:10809/disk0").unwrap();
    let nbds_err = TcpNbdBlockSource::connect(&nbds_cfg, &["192.0.2.10:10809".parse().unwrap()])
        .await
        .err()
        .expect("nbds must be rejected");
    assert!(nbds_err.to_string().contains("nbds://"));

    let cdi_err = validate_cdi_upload_url(
        "not-a-url-secret-value-12345",
        &default_cdi_upload_allowed_hosts(),
    )
    .unwrap_err();
    assert!(!cdi_err.contains("secret-value-12345"));

    let api_vm: ApiDiscoveredVm = DiscoveredProxmoxVm {
        vm_id: 2079,
        node: "epyc".to_string(),
        name: "tiny-2079".to_string(),
        status: "running".to_string(),
        config: ProxmoxVmConfig {
            name: Some("tiny-2079".to_string()),
            cores: 2,
            memory_mib: 2048,
            ostype: Some("l26".to_string()),
            bios: Some("ovmf".to_string()),
            nics: vec![ProxmoxNic {
                interface: "net0".to_string(),
                model: "virtio".to_string(),
                mac_address: "52:54:00:aa:bb:cc".to_string(),
                bridge: "vmbr1".to_string(),
                vlan_id: Some(200),
            }],
            disks: vec![ProxmoxDisk {
                interface: "scsi0".to_string(),
                storage: "local-lvm".to_string(),
                volume_id: "vm-2079-disk-0".to_string(),
                size_bytes: 1 << 30,
                format: Some("raw".to_string()),
            }],
        },
    }
    .into();
    let vm_json = serde_json::to_value(&api_vm).unwrap();
    assert_eq!(vm_json["source_vm_id"], "2079");
    assert_eq!(vm_json["node_name"], "epyc");
    assert_eq!(vm_json["power_state"], "running");
    assert_eq!(vm_json["disks"][0]["disk_id"], "scsi0");
    assert_eq!(vm_json["nics"][0]["mac_address"], "52:54:00:aa:bb:cc");

    let openstack_parsed: SourceProvider = serde_json::from_str(r#""openstack""#).unwrap();
    let openstack_alias: SourceProvider = serde_json::from_str(r#""open_stack""#).unwrap();
    assert_eq!(openstack_parsed, SourceProvider::OpenStack);
    assert_eq!(openstack_alias, SourceProvider::OpenStack);

    let dir = temp_dir("hardening");
    let store = CheckpointStore::new(dir.join("ckpts")).unwrap();
    let cfg = ServerConfig {
        auth_token: Some("tok-h".to_string()),
        allow_unauthenticated: false,
        scratch_dir: dir.join("scratch"),
        allow_local_file_sources: false,
        ..ServerConfig::default()
    };
    let router = build_router_with_config(store, cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    for bad_req in [
        json!({
            "name": "nbds-vm",
            "tenant_id": "prod",
            "provider": "nbd",
            "disks": [{"disk_id": "d0", "source_uri": "nbds://192.0.2.10:10809/d0"}]
        }),
        json!({
            "name": "multi-vm",
            "tenant_id": "prod",
            "provider": "nbd",
            "disks": [
                {"disk_id": "d0", "source_uri": "nbd://192.0.2.10:10809/d0"},
                {"disk_id": "d1", "source_uri": "nbd://192.0.2.10:10809/d1"}
            ]
        }),
        json!({
            "name": "secret-ep",
            "tenant_id": "prod",
            "provider": "proxmox",
            "source_endpoint": "https://user:pass@192.0.2.10:8006",
            "source_node": "epyc",
            "source_vm_id": "2079",
            "disks": [{"disk_id": "d0", "source_uri": "nbd://192.0.2.10:10809/d0"}]
        }),
        json!({
            "name": "query-nbd",
            "tenant_id": "prod",
            "provider": "nbd",
            "disks": [{"disk_id": "d0", "source_uri": "nbd://192.0.2.10:10809/d0?token=leak"}]
        }),
        json!({
            "name": "pve-missing-id",
            "tenant_id": "prod",
            "provider": "proxmox",
            "source_endpoint": "https://192.0.2.10:8006",
            "disks": [{"disk_id": "d0", "source_uri": "nbd://192.0.2.10:10809/d0"}]
        }),
    ] {
        let (code, body) = send_http_auth(
            addr,
            "POST",
            "/api/v1/migrations",
            Some("tok-h"),
            Some(&bad_req.to_string()),
        )
        .await;
        assert_eq!(code, 400, "expected 400 for {bad_req}, got {code}: {body}");
        assert!(!body.contains("pass"));
        assert!(!body.contains("leak"));
    }

    let mut job = MigrationJob::new(
        "mig-pve-req",
        "pve-vm",
        "prod",
        SourceProvider::Proxmox,
        vec![migrator_core::DiskMigrationSpec {
            disk_id: "d0".to_string(),
            source_uri: "nbd://192.0.2.10:10809/d0".to_string(),
            target_uri: dir.join("scratch/mig-pve-req-disk-0.raw").to_string_lossy().into_owned(),
            size_bytes: 0,
            expected_sha256: None,
            transferred_bytes: 0,
            extents: Vec::new(),
            scanned_bytes: 0,
            zero_chunks_skipped: 0,
            sha256_checksum: None,
            target_datavolume: None,
        }],
    );
    job.source_endpoint = Some("https://192.0.2.10:8006".to_string());
    job.source_node = Some("epyc".to_string());
    job.source_vm_id = Some("2079".to_string());
    job.transition_to(MigrationState::BaseCopy).unwrap();
    job.transition_to(MigrationState::DeltaSync).unwrap();
    let ckpt_store = CheckpointStore::new(dir.join("ckpts")).unwrap();
    ckpt_store.save(&job).unwrap();

    let (code, body) = send_http_auth(
        addr,
        "POST",
        "/api/v1/migrations/mig-pve-req/cutover",
        Some("tok-h"),
        Some(r#"{"skip_virtio_inject":true}"#),
    )
    .await;
    assert_eq!(code, 400, "proxmox cutover without creds must fail: {body}");
    let after = ckpt_store.load("mig-pve-req").unwrap();
    assert_eq!(after.state, MigrationState::DeltaSync);

    std::env::set_var("PVE_API_TOKEN_ID", "svc@pve!tok");
    std::env::set_var("PVE_API_TOKEN_SECRET", "super-secret");
    std::env::set_var("PVE_ENDPOINT_URL", "https://192.0.2.10:8006");
    let override_disc = json!({
        "endpoint_url": "https://evil.example.com:8006"
    })
    .to_string();
    let (code, override_body) = send_http_auth(
        addr,
        "POST",
        "/api/v1/discover",
        Some("tok-h"),
        Some(&override_disc),
    )
    .await;
    std::env::remove_var("PVE_API_TOKEN_ID");
    std::env::remove_var("PVE_API_TOKEN_SECRET");
    std::env::remove_var("PVE_ENDPOINT_URL");
    assert_eq!(code, 400, "expected 400 for endpoint override: {override_body}");

    let _ = fs::remove_dir_all(&dir);
}
