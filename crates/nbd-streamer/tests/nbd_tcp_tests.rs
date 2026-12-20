use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Bytes;
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use migrator_core::sha256_bytes;
use nbd_streamer::nbd_tcp::{
    NBD_FLAG_C_FIXED_NEWSTYLE, NBD_FLAG_C_NO_ZEROES, NBD_IHAVEOPT, NBD_OPT_GO, NBD_REP_ACK,
    NBD_REP_INFO, NBD_REP_MAGIC,
};
use nbd_streamer::{
    build_rustls_client_config, upload_file_with_client, ChunkedStreamer,
    FileBlockBackend, NbdCommand, NbdEndpointConfig, NbdRequestFrame, StreamConfig,
    TcpNbdBlockSource, TcpNbdPushServer, NBD_SIMPLE_REPLY_MAGIC,
};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;
use url::Url;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ark_nbd_tcp_test_{}_{}_{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn tcp_nbd_pull_client_streams_and_verifies_sha256() {
    let dir = temp_dir("pull");
    let src_path = dir.join("src.raw");
    let dst_path = dir.join("dst.raw");

    let chunk_size = 4096usize;
    let mut payload = vec![0u8; chunk_size * 4];
    payload[0..chunk_size].fill(0xDE);
    payload[chunk_size * 3..chunk_size * 4].fill(0xAD);
    fs::write(&src_path, &payload).unwrap();
    let expected_sha = sha256_bytes(&payload);

    let src_file = Arc::new(FileBlockBackend::open_read_only(&src_path).await.unwrap());
    let dummy_sink = Arc::new(
        FileBlockBackend::open_read_write(dir.join("unused.raw"), true, Some(payload.len() as u64))
            .await
            .unwrap(),
    );
    let server = TcpNbdPushServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        "vm-2079-scsi0".to_string(),
        vec!["127.0.0.1".parse().unwrap()],
        payload.len() as u64,
    )
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        server
            .accept_and_serve(dummy_sink, Some(src_file))
            .await
            .unwrap();
    });

    let cfg = NbdEndpointConfig::tcp("127.0.0.1", addr.port(), "vm-2079-scsi0");
    let nbd_src = Arc::new(TcpNbdBlockSource::connect(&cfg, &[addr]).await.unwrap());
    let dst = Arc::new(
        FileBlockBackend::open_read_write(&dst_path, true, Some(payload.len() as u64))
            .await
            .unwrap(),
    );

    let streamer = ChunkedStreamer::new(StreamConfig {
        chunk_size,
        max_in_flight: 2,
        skip_zero_chunks: true,
        verify_sha256: Some(expected_sha.clone()),
    })
    .unwrap();
    let stats = streamer.stream_full(Arc::clone(&nbd_src), dst).await.unwrap();
    nbd_src.disconnect().await.unwrap();
    srv_task.await.unwrap();

    assert_eq!(stats.bytes_scanned, payload.len() as u64);
    assert_eq!(stats.bytes_transferred, (chunk_size * 2) as u64);
    assert_eq!(stats.zero_chunks_skipped, 2);
    assert_eq!(stats.sha256_hex, expected_sha);
    assert_eq!(fs::read(&dst_path).unwrap(), payload);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tcp_nbd_push_server_accepts_writes_and_zeroes() {
    let dir = temp_dir("push");
    let dst_path = dir.join("push.raw");
    let size = 8192u64;
    let sink = Arc::new(
        FileBlockBackend::open_read_write(&dst_path, true, Some(size))
            .await
            .unwrap(),
    );
    let server = TcpNbdPushServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        "mig-secret-export".to_string(),
        vec!["127.0.0.1".parse().unwrap()],
        size,
    )
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();

    let srv_task = tokio::spawn(async move { server.accept_and_serve(sink, None).await.unwrap() });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let _magic = client.read_u64().await.unwrap();
    let _ihave = client.read_u64().await.unwrap();
    let _flags = client.read_u16().await.unwrap();
    client
        .write_u32(NBD_FLAG_C_FIXED_NEWSTYLE | NBD_FLAG_C_NO_ZEROES)
        .await
        .unwrap();
    let name = b"mig-secret-export";
    client.write_u64(NBD_IHAVEOPT).await.unwrap();
    client.write_u32(NBD_OPT_GO).await.unwrap();
    client.write_u32((4 + name.len() + 2) as u32).await.unwrap();
    client.write_u32(name.len() as u32).await.unwrap();
    client.write_all(name).await.unwrap();
    client.write_u16(0).await.unwrap();
    client.flush().await.unwrap();

    loop {
        let rm = client.read_u64().await.unwrap();
        assert_eq!(rm, NBD_REP_MAGIC);
        let _opt = client.read_u32().await.unwrap();
        let rep_type = client.read_u32().await.unwrap();
        let rep_len = client.read_u32().await.unwrap() as usize;
        let mut buf = vec![0u8; rep_len];
        if rep_len > 0 {
            client.read_exact(&mut buf).await.unwrap();
        }
        if rep_type == NBD_REP_ACK {
            break;
        }
        assert_eq!(rep_type, NBD_REP_INFO);
    }

    let payload = vec![0x42u8; 4096];
    let write_frame = NbdRequestFrame {
        flags: 0,
        command: NbdCommand::Write,
        handle: 1,
        offset: 0,
        length: payload.len() as u32,
    };
    client.write_all(&write_frame.to_bytes()).await.unwrap();
    client.write_all(&payload).await.unwrap();
    client.flush().await.unwrap();
    assert_eq!(client.read_u32().await.unwrap(), NBD_SIMPLE_REPLY_MAGIC);
    assert_eq!(client.read_u32().await.unwrap(), 0);
    assert_eq!(client.read_u64().await.unwrap(), 1);

    let disc = NbdRequestFrame {
        flags: 0,
        command: NbdCommand::Disconnect,
        handle: 2,
        offset: 0,
        length: 0,
    };
    client.write_all(&disc.to_bytes()).await.unwrap();
    client.flush().await.unwrap();

    let written = srv_task.await.unwrap();
    assert_eq!(written, 4096);
    let got = fs::read(&dst_path).unwrap();
    assert_eq!(&got[..4096], payload.as_slice());
    assert!(got[4096..].iter().all(|&b| b == 0));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cdi_upload_streams_file_with_bearer_and_sha256_integrity() {
    nbd_streamer::ensure_crypto_provider();
    let dir = temp_dir("cdi");
    let file_path = dir.join("disk.raw");
    let mut payload = vec![0x33u8; 200 * 1024];
    payload[0] = 0x51;
    payload[1] = 0x46;
    fs::write(&file_path, &payload).unwrap();
    let expected_sha = sha256_bytes(&payload);

    let certified =
        generate_simple_self_signed(vec!["cdi-uploadproxy.local".to_string()]).unwrap();
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let fp = hex::encode(Sha256::digest(cert_der.as_ref()));
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let received = Arc::new(Mutex::new((String::new(), 0usize, Vec::<u8>::new())));
    let received_srv = Arc::clone(&received);
    let app = Router::new().route(
        "/v1beta1/upload",
        post(move |headers: HeaderMap, body: Bytes| {
            let received = Arc::clone(&received_srv);
            async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let len = headers
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                *received.lock().await = (auth, len, body.to_vec());
                StatusCode::OK
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let svc = hyper_util::service::TowerToHyperService::new(app.clone());
        let _ = Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), svc)
            .await;
    });

    let tls_cfg = build_rustls_client_config(None, Some(&fp)).unwrap();
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .resolve_to_addrs("cdi-uploadproxy.local", &[addr])
        .build()
        .unwrap();
    let url = Url::parse(&format!(
        "https://cdi-uploadproxy.local:{}/v1beta1/upload",
        addr.port()
    ))
    .unwrap();
    let res = upload_file_with_client(&file_path, &url, "ephemeral-cdi-tok", &client)
        .await
        .unwrap();
    assert_eq!(res.status_code, 200);
    assert_eq!(res.bytes_uploaded, payload.len() as u64);

    let guard = received.lock().await;
    assert_eq!(guard.0, "Bearer ephemeral-cdi-tok");
    assert_eq!(guard.1, payload.len());
    assert_eq!(sha256_bytes(&guard.2), expected_sha);

    let _ = fs::remove_dir_all(&dir);
}
