use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use migrator_core::{
    sha256_bytes, sha256_file, verify_sha256, CheckpointStore, DiskExtent, DiskMigrationSpec,
    MigrationJob, MigrationState, MigratorError, SourceProvider, StreamingSha256,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ark_migrator_core_test_{}_{}_{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_job(id: &str) -> MigrationJob {
    MigrationJob::new(
        id,
        "web-vm-01",
        "tenant-a",
        SourceProvider::Vmware,
        vec![DiskMigrationSpec {
            disk_id: "disk-0".to_string(),
            source_uri: "nbd+unix:///disk0?socket=/tmp/vddk.sock".to_string(),
            target_uri: "/var/lib/ark/disk-0.raw".to_string(),
            size_bytes: 1024 * 1024,
            expected_sha256: None,
            transferred_bytes: 0,
            extents: vec![DiskExtent {
                offset: 0,
                length: 65536,
                dirty: true,
            }],
            scanned_bytes: 0,
            zero_chunks_skipped: 0,
            sha256_checksum: None,
            target_datavolume: None,
        }],
    )
}

#[test]
fn state_machine_enforces_strict_order() {
    let mut state = MigrationState::Inventory;
    assert!(!state.can_transition(MigrationState::CutoverBoot));
    assert!(!state.can_transition(MigrationState::DeltaSync));
    assert!(state.can_transition(MigrationState::BaseCopy));

    state.transition_to(MigrationState::BaseCopy).unwrap();
    assert!(!state.can_transition(MigrationState::CutoverBoot));
    state.transition_to(MigrationState::DeltaSync).unwrap();
    state.transition_to(MigrationState::DeltaSync).unwrap();
    assert!(!state.can_transition(MigrationState::CutoverBoot));
    state.transition_to(MigrationState::CutoverQuiesce).unwrap();
    state.transition_to(MigrationState::VirtIOInject).unwrap();
    state.transition_to(MigrationState::CutoverBoot).unwrap();
    state.transition_to(MigrationState::Completed).unwrap();
    assert!(state.is_terminal());
    assert!(!state.can_transition(MigrationState::RolledBack));
}

#[test]
fn job_blocks_cutover_without_prerequisites_and_allows_pre_cutover_rollback() {
    let mut job = sample_job("job-jump");
    let err = job.transition_to(MigrationState::CutoverBoot).unwrap_err();
    assert!(matches!(err, MigratorError::InvalidTransition { .. }));

    job.transition_to(MigrationState::BaseCopy).unwrap();
    job.transition_to(MigrationState::DeltaSync).unwrap();
    job.fail_pre_cutover("network blip").unwrap();
    assert_eq!(job.state, MigrationState::Failed);
    assert!(job.source_vm_untouched);

    job.rollback().unwrap();
    assert_eq!(job.state, MigrationState::RolledBack);
    assert!(job.source_vm_untouched);
}

#[test]
fn job_forbids_rollback_after_cutover_boot() {
    let mut job = sample_job("job-cutover");
    job.transition_to(MigrationState::BaseCopy).unwrap();
    job.transition_to(MigrationState::DeltaSync).unwrap();
    job.transition_to(MigrationState::CutoverQuiesce).unwrap();
    job.transition_to(MigrationState::VirtIOInject).unwrap();
    job.transition_to(MigrationState::CutoverBoot).unwrap();
    assert!(!job.source_vm_untouched);

    let err = job.rollback().unwrap_err();
    assert!(matches!(err, MigratorError::RollbackUnsafe));
}

#[test]
fn checkpoint_store_atomic_save_load_list_delete() {
    let dir = temp_dir("ckpt");
    let store = CheckpointStore::new(&dir).unwrap();

    let mut job = sample_job("job-001");
    job.transition_to(MigrationState::BaseCopy).unwrap();
    store.save(&job).unwrap();

    job.transition_to(MigrationState::DeltaSync).unwrap();
    store.save(&job).unwrap();

    let loaded = store.load("job-001").unwrap();
    assert_eq!(loaded.state, MigrationState::DeltaSync);
    assert_eq!(loaded.checkpoint_version, 2);
    assert_eq!(store.list().unwrap().len(), 1);

    store.delete("job-001").unwrap();
    assert!(matches!(
        store.load("job-001").unwrap_err(),
        MigratorError::CheckpointNotFound(_)
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn checksum_helpers_match() {
    let data = b"ark-cloud-migrator-block";
    let expected = sha256_bytes(data);

    let mut stream = StreamingSha256::new();
    stream.update(&data[..9]);
    stream.update(&data[9..]);
    let actual = stream.finalize_hex();
    verify_sha256(&expected, &actual).unwrap();

    let dir = temp_dir("sha");
    let file_path = dir.join("disk.bin");
    fs::write(&file_path, data).unwrap();
    let file_hex = sha256_file(&file_path).unwrap();
    verify_sha256(&expected, &file_hex).unwrap();

    assert!(matches!(
        verify_sha256(&expected, "0000").unwrap_err(),
        MigratorError::ChecksumMismatch { .. }
    ));

    let _ = fs::remove_dir_all(&dir);
}
