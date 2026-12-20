use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use providers::proxmox_client::{ProxmoxApiClient, ProxmoxEndpoint, SecretToken};
use providers::ssrf::{resolve_and_pin_url, validate_ip, IpCidr, SsrfPolicy};
use providers::ProviderError;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use url::Url;

#[test]
fn ssrf_policy_blocks_internal_and_enforces_dual_opt_in_private_lan() {
    let strict = SsrfPolicy::default();
    for raw in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "10.244.1.5",
        "10.96.0.10",
        "100.64.0.1",
        "192.168.100.11",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(validate_ip(ip, &strict, false).is_err(), "expected {raw} blocked");
        assert!(validate_ip(ip, &strict, true).is_err(), "expected {raw} blocked without server opt-in");
    }

    let lan_policy = SsrfPolicy {
        server_allow_private_lan: true,
        allowed_cidrs: vec!["192.168.100.0/24".parse::<IpCidr>().unwrap()],
        cluster_node_ips: vec!["192.168.100.99".parse().unwrap()],
    };
    assert!(validate_ip("192.168.100.11".parse().unwrap(), &lan_policy, true).is_ok());
    assert!(validate_ip("192.168.100.11".parse().unwrap(), &lan_policy, false).is_err());
    assert!(validate_ip("192.168.200.72".parse().unwrap(), &lan_policy, true).is_err());
    assert!(validate_ip("192.168.100.99".parse().unwrap(), &lan_policy, true).is_err());
    assert!(validate_ip("169.254.169.254".parse().unwrap(), &lan_policy, true).is_err());
    assert!(validate_ip("10.244.0.1".parse().unwrap(), &lan_policy, true).is_err());
    assert!(validate_ip("8.8.8.8".parse().unwrap(), &strict, false).is_ok());
}

#[tokio::test]
async fn ssrf_blocks_insecure_and_embedded_credentials_urls() {
    let policy = SsrfPolicy::default();
    assert!(matches!(
        resolve_and_pin_url("http://8.8.8.8:8006", &policy, false, false).await,
        Err(ProviderError::SsrfBlocked(_))
    ));
    assert!(matches!(
        resolve_and_pin_url("file:///etc/passwd", &policy, false, false).await,
        Err(ProviderError::SsrfBlocked(_))
    ));
    assert!(matches!(
        resolve_and_pin_url("https://user:pass@8.8.8.8:8006", &policy, false, false).await,
        Err(ProviderError::SsrfBlocked(_))
    ));
}

#[derive(Clone)]
struct MockPveState {
    stopped: Arc<AtomicBool>,
    expected_auth: String,
}

async fn start_mock_pve_https(state: MockPveState) -> (SocketAddr, String, String) {
    nbd_streamer::ensure_crypto_provider();
    let certified = generate_simple_self_signed(vec!["pve.local".to_string(), "127.0.0.1".to_string()]).unwrap();
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let fp = hex::encode(Sha256::digest(cert_der.as_ref()));
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let ca_pem = certified.cert.pem();

    let server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let app = Router::new()
        .route("/api2/json/cluster/resources", get(mock_resources))
        .route("/api2/json/nodes/:node/qemu/:vmid/config", get(mock_config))
        .route("/api2/json/nodes/:node/qemu/:vmid/status/shutdown", post(mock_shutdown))
        .route("/api2/json/nodes/:node/qemu/:vmid/status/current", get(mock_status))
        .route("/api2/json/nodes/:node/qemu/:vmid/status/start", post(mock_start))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper_util::service::TowerToHyperService::new(app.clone());
                let _ = Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    (addr, fp, ca_pem)
}

fn check_auth(headers: &HeaderMap, expected: &str) -> Result<(), StatusCode> {
    let got = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if got == expected {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn mock_resources(
    State(st): State<MockPveState>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&headers, &st.expected_auth)?;
    Ok(Json(json!({
        "data": [
            {"type": "qemu", "node": "epyc", "vmid": 2079, "name": "tiny-mig", "status": "running", "template": 0},
            {"type": "qemu", "node": "epyc", "vmid": 9001, "name": "tmpl", "status": "stopped", "template": 1}
        ]
    })))
}

async fn mock_config(
    State(st): State<MockPveState>,
    headers: HeaderMap,
    Path((_node, _vmid)): Path<(String, u32)>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&headers, &st.expected_auth)?;
    Ok(Json(json!({
        "data": {
            "name": "tiny-mig",
            "cores": 2,
            "memory": 512,
            "bios": "ovmf",
            "net0": "virtio=BC:24:11:AA:BB:CC,bridge=vmbr1,tag=200",
            "scsi0": "local-lvm:vm-2079-disk-0,size=2G"
        }
    })))
}

async fn mock_shutdown(
    State(st): State<MockPveState>,
    headers: HeaderMap,
    Path((_node, _vmid)): Path<(String, u32)>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&headers, &st.expected_auth)?;
    st.stopped.store(true, Ordering::SeqCst);
    Ok(Json(json!({"data": "UPID:shutdown"})))
}

async fn mock_status(
    State(st): State<MockPveState>,
    headers: HeaderMap,
    Path((_node, _vmid)): Path<(String, u32)>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&headers, &st.expected_auth)?;
    let status = if st.stopped.load(Ordering::SeqCst) {
        "stopped"
    } else {
        "running"
    };
    Ok(Json(json!({"data": {"status": status}})))
}

async fn mock_start(
    State(st): State<MockPveState>,
    headers: HeaderMap,
    Path((_node, _vmid)): Path<(String, u32)>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&headers, &st.expected_auth)?;
    st.stopped.store(false, Ordering::SeqCst);
    Ok(Json(json!({"data": "UPID:start"})))
}

#[tokio::test]
async fn proxmox_client_pins_fingerprint_and_controls_vm_lifecycle() {
    let stopped = Arc::new(AtomicBool::new(false));
    let state = MockPveState {
        stopped: Arc::clone(&stopped),
        expected_auth: "PVEAPIToken=ark@pve!mig=secret-token-value".to_string(),
    };
    let (addr, fp, ca_pem) = start_mock_pve_https(state).await;
    let url = Url::parse(&format!("https://pve.local:{}", addr.port())).unwrap();

    let bad_client = ProxmoxApiClient::new(ProxmoxEndpoint {
        endpoint_url: url.to_string(),
        node_name: Some("epyc".to_string()),
        token_id: "ark@pve!mig".to_string(),
        token_secret: SecretToken::new("secret-token-value"),
        ca_pem: None,
        tls_fingerprint_sha256: Some("00".repeat(32)),
        allow_private_lan: true,
    });
    assert!(bad_client.discover_vms_pinned(url.clone(), &[addr]).await.is_err());

    let debug_str = format!("{:?}", SecretToken::new("super-secret"));
    assert_eq!(debug_str, "[REDACTED]");

    let client = ProxmoxApiClient::new(ProxmoxEndpoint {
        endpoint_url: url.to_string(),
        node_name: Some("epyc".to_string()),
        token_id: "ark@pve!mig".to_string(),
        token_secret: SecretToken::new("secret-token-value"),
        ca_pem: None,
        tls_fingerprint_sha256: Some(fp),
        allow_private_lan: true,
    });
    let vms = client.discover_vms_pinned(url.clone(), &[addr]).await.unwrap();
    assert_eq!(vms.len(), 1);
    assert_eq!(vms[0].vm_id, 2079);
    assert_eq!(vms[0].config.bios.as_deref(), Some("ovmf"));
    assert_eq!(vms[0].config.nics[0].mac_address, "bc:24:11:aa:bb:cc");

    let ca_client = ProxmoxApiClient::new(ProxmoxEndpoint {
        endpoint_url: url.to_string(),
        node_name: Some("epyc".to_string()),
        token_id: "ark@pve!mig".to_string(),
        token_secret: SecretToken::new("secret-token-value"),
        ca_pem: Some(ca_pem),
        tls_fingerprint_sha256: None,
        allow_private_lan: true,
    });
    assert_eq!(ca_client.discover_vms_pinned(url.clone(), &[addr]).await.unwrap().len(), 1);

    client
        .shutdown_vm_and_wait_pinned(url.clone(), &[addr], "epyc", 2079, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(stopped.load(Ordering::SeqCst));

    client.start_vm_pinned(url, &[addr], "epyc", 2079).await.unwrap();
    assert!(!stopped.load(Ordering::SeqCst));
}
