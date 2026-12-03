use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use migrator_core::{sha256_bytes, DiskExtent};
use nbd_streamer::{
    is_all_zero, verify_target_sha256, BlockSink, BlockSource, ChunkedStreamer, FileBlockBackend,
    NbdCommand, NbdEndpointConfig, NbdRequestFrame, StreamConfig, StreamError,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ark_nbd_streamer_test_{}_{}_{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn stream_full_skips_zero_chunks_and_verifies_sha256() {
    let dir = temp_dir("full");
    let src_path = dir.join("src.raw");
    let dst_path = dir.join("dst.raw");

    let chunk_size = 4096usize;
    let mut payload = vec![0u8; chunk_size * 4];
    payload[0..chunk_size].fill(0xAA);
    payload[chunk_size * 2..chunk_size * 3].fill(0x55);
    fs::write(&src_path, &payload).unwrap();

    let expected_sha = sha256_bytes(&payload);

    let src = Arc::new(FileBlockBackend::open_read_only(&src_path).await.unwrap());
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

    let stats = streamer.stream_full(src, Arc::clone(&dst)).await.unwrap();
    dst.flush().await.unwrap();
    assert_eq!(stats.bytes_scanned, (chunk_size * 4) as u64);
    assert_eq!(stats.bytes_transferred, (chunk_size * 2) as u64);
    assert_eq!(stats.zero_chunks_skipped, 2);
    assert_eq!(stats.chunks_processed, 4);
    assert_eq!(stats.sha256_hex, expected_sha);

    let verified = verify_target_sha256(dst.as_ref(), &expected_sha, chunk_size)
        .await
        .unwrap();
    assert_eq!(verified, expected_sha);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stream_extents_copies_only_dirty_ranges() {
    let dir = temp_dir("extents");
    let src_path = dir.join("src.raw");
    let dst_path = dir.join("dst.raw");

    let mut src_data = vec![0x11u8; 8192];
    src_data[4096..8192].fill(0x22);
    fs::write(&src_path, &src_data).unwrap();

    let dst_init = vec![0xFFu8; 8192];
    fs::write(&dst_path, &dst_init).unwrap();

    let src = Arc::new(FileBlockBackend::open_read_only(&src_path).await.unwrap());
    let dst = Arc::new(
        FileBlockBackend::open_read_write(&dst_path, false, None)
            .await
            .unwrap(),
    );

    let extents = vec![
        DiskExtent {
            offset: 0,
            length: 4096,
            dirty: false,
        },
        DiskExtent {
            offset: 4096,
            length: 4096,
            dirty: true,
        },
    ];

    let streamer = ChunkedStreamer::new(StreamConfig {
        chunk_size: 2048,
        max_in_flight: 2,
        skip_zero_chunks: true,
        verify_sha256: None,
    })
    .unwrap();

    let stats = streamer
        .stream_extents(src, Arc::clone(&dst), &extents)
        .await
        .unwrap();
    assert_eq!(stats.bytes_scanned, 4096);
    assert_eq!(stats.bytes_transferred, 4096);

    let dst_bytes = dst.read_at(0, 8192).await.unwrap();
    assert!(dst_bytes[0..4096].iter().all(|&b| b == 0xFF));
    assert!(dst_bytes[4096..8192].iter().all(|&b| b == 0x22));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn verify_sha256_mismatch_returns_error() {
    let dir = temp_dir("mismatch");
    let src_path = dir.join("src.raw");
    let dst_path = dir.join("dst.raw");
    fs::write(&src_path, b"hello-ark").unwrap();

    let src = Arc::new(FileBlockBackend::open_read_only(&src_path).await.unwrap());
    let dst = Arc::new(
        FileBlockBackend::open_read_write(&dst_path, true, Some(9))
            .await
            .unwrap(),
    );

    let streamer = ChunkedStreamer::new(StreamConfig {
        chunk_size: 4096,
        max_in_flight: 1,
        skip_zero_chunks: true,
        verify_sha256: Some("deadbeef".to_string()),
    })
    .unwrap();

    let err = streamer.stream_full(src, dst).await.unwrap_err();
    assert!(matches!(err, StreamError::ChecksumMismatch { .. }));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn nbd_uri_and_frame_roundtrip_and_zero_check() {
    assert!(is_all_zero(&[0u8; 1025]));
    let mut non_zero = [0u8; 64];
    non_zero[63] = 1;
    assert!(!is_all_zero(&non_zero));

    let tcp = NbdEndpointConfig::tcp("10.0.0.5", 10809, "disk0");
    assert_eq!(tcp.uri(), "nbd://10.0.0.5:10809/disk0");
    assert_eq!(NbdEndpointConfig::from_uri(&tcp.uri()).unwrap(), tcp);

    let unix = NbdEndpointConfig::unix("/var/run/vddk.sock", "vmdk0");
    assert_eq!(unix.uri(), "nbd+unix:///vmdk0?socket=/var/run/vddk.sock");
    assert_eq!(NbdEndpointConfig::from_uri(&unix.uri()).unwrap(), unix);

    let frame = NbdRequestFrame {
        flags: 1,
        command: NbdCommand::Write,
        handle: 42,
        offset: 8192,
        length: 4096,
    };
    let raw = frame.to_bytes();
    assert_eq!(NbdRequestFrame::from_bytes(&raw).unwrap(), frame);
}
