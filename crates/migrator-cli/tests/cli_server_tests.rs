use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use migrator_cli::server::build_router;
use migrator_core::{CheckpointStore, MigrationJob, MigrationState, SourceProvider};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ark_migrator_cli_test_{}_{}_{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

async fn send_http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let status_line = head.lines().next().unwrap();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, resp_body.to_string())
}

#[tokio::test]
async fn http_api_endpoints_work_end_to_end() {
    let dir = temp_dir("http");
    let store = CheckpointStore::new(&dir).unwrap();
    let router = build_router(store);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let (code, body) = send_http(addr, "GET", "/healthz", None).await;
    assert_eq!(code, 200);
    let health: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["status"], "ok");

    let bad_provider = serde_json::json!({
        "id": "mig-vmw",
        "name": "vm-vmw",
        "tenant_id": "t1",
        "provider": "vmware",
        "disks": [{"disk_id": "d0", "source_uri": format!("{}://192.168.100.11:10809/d0", "nbd")}]
    })
    .to_string();
    let (code, _) = send_http(addr, "POST", "/api/v1/migrations", Some(&bad_provider)).await;
    assert_eq!(code, 400);

    let empty_disks = serde_json::json!({
        "id": "mig-empty",
        "name": "vm-empty",
        "tenant_id": "t1",
        "provider": "nbd",
        "disks": []
    })
    .to_string();
    let (code, _) = send_http(addr, "POST", "/api/v1/migrations", Some(&empty_disks)).await;
    assert_eq!(code, 400);

    let create_req = serde_json::json!({
        "id": "mig-100",
        "name": "vm-100",
        "tenant_id": "t1",
        "provider": "nbd",
        "disks": [{"disk_id": "disk-0", "source_uri": format!("{}://192.0.2.10:10809/disk0", "nbd")}]
    })
    .to_string();
    let (code, body) = send_http(addr, "POST", "/api/v1/migrations", Some(&create_req)).await;
    assert_eq!(code, 201);
    let created: MigrationJob = serde_json::from_str(&body).unwrap();
    assert_eq!(created.id, "mig-100");
    assert_eq!(created.state, MigrationState::Inventory);

    let (code, body) = send_http(addr, "GET", "/api/v1/migrations", None).await;
    assert_eq!(code, 200);
    let list: Vec<MigrationJob> = serde_json::from_str(&body).unwrap();
    assert_eq!(list.len(), 1);

    let (code, body) = send_http(addr, "GET", "/api/v1/migrations/mig-100", None).await;
    assert_eq!(code, 200);
    let fetched: MigrationJob = serde_json::from_str(&body).unwrap();
    assert_eq!(fetched.provider, SourceProvider::Nbd);

    let (code, body) = send_http(addr, "POST", "/api/v1/migrations/mig-100/rollback", None).await;
    assert_eq!(code, 200);
    let rolled_back: MigrationJob = serde_json::from_str(&body).unwrap();
    assert_eq!(rolled_back.state, MigrationState::RolledBack);

    let (code, _) = send_http(addr, "GET", "/api/v1/migrations/missing", None).await;
    assert_eq!(code, 404);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_translate_openstack_and_stream_disk_subcommands() {
    let dir = temp_dir("cli");
    let neutron_file = dir.join("neutron.json");
    let tx_out = dir.join("tx.json");
    fs::write(
        &neutron_file,
        r#"{
            "tenant_id": "t-demo",
            "networks": [
                {
                    "id": "n1",
                    "name": "vpc-demo",
                    "tenant_id": "t-demo",
                    "description": "demo",
                    "provider_segmentation_id": 101
                }
            ],
            "subnets": [
                {
                    "id": "s1",
                    "name": "sub-demo",
                    "tenant_id": "t-demo",
                    "network_id": "n1",
                    "cidr": "10.30.1.0/24",
                    "gateway_ip": "10.30.1.1"
                }
            ],
            "security_groups": []
        }"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_ark-migrator");
    let status = Command::new(bin)
        .args([
            "translate-openstack",
            "--input",
            neutron_file.to_str().unwrap(),
            "--output",
            tx_out.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let tx: Value = serde_json::from_str(&fs::read_to_string(&tx_out).unwrap()).unwrap();
    assert_eq!(tx["operations"][0]["kind"], "RESOURCE_KIND_VPC");
    assert_eq!(tx["operations"][0]["spec"]["cidr_block"], "10.30.1.0/24");
    assert_eq!(tx["operations"][1]["kind"], "RESOURCE_KIND_SUBNET");
    assert_eq!(tx["operations"][1]["spec"]["vlan_id"], 101);

    let src_disk = dir.join("src.raw");
    let dst_disk = dir.join("dst.raw");
    let mut data = vec![0u8; 8192];
    data[0..4096].fill(0xAB);
    fs::write(&src_disk, &data).unwrap();

    let output = Command::new(bin)
        .args([
            "stream-disk",
            "--source",
            src_disk.to_str().unwrap(),
            "--target",
            dst_disk.to_str().unwrap(),
            "--chunk-size",
            "4096",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stats: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stats["bytes_scanned"], 8192);
    assert_eq!(stats["bytes_transferred"], 4096);
    assert_eq!(stats["zero_chunks_skipped"], 1);
    assert_eq!(fs::read(&dst_disk).unwrap(), data);

    let pve_file = dir.join("pve.json");
    fs::write(
        &pve_file,
        r#"{"data":{"name":"web-pve","cores":4,"memory":4096,"net0":"virtio=02:11:22:33:44:55,bridge=vmbr0","scsi0":"local-lvm:vm-101-disk-0,size=16G"}}"#,
    )
    .unwrap();
    let plan_out = Command::new(bin)
        .args([
            "plan",
            "--provider",
            "proxmox",
            "--input",
            pve_file.to_str().unwrap(),
            "--vm",
            "101",
        ])
        .output()
        .unwrap();
    assert!(plan_out.status.success());
    let plan_json: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(plan_json["provider"], "proxmox");
    assert_eq!(
        plan_json["drive_mirror_steps"][0]["target_nbd_uri"],
        "nbd://127.0.0.1:10809/vm-101-scsi0"
    );

    let _ = fs::remove_dir_all(&dir);
}
