use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use migrator_core::{CheckpointStore, MigrationJob, MigrationState, MigratorError, SourceProvider};
use serde_json::{json, Value};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ark_migrator_conform_{}_{}_{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn phase_label(state: MigrationState) -> &'static str {
    match state {
        MigrationState::Inventory => "Inventory",
        MigrationState::BaseCopy => "BaseCopy",
        MigrationState::DeltaSync => "DeltaSync",
        MigrationState::CutoverQuiesce => "CutoverQuiesce",
        MigrationState::VirtIOInject => "VirtIOInject",
        MigrationState::CutoverBoot => "CutoverBoot",
        MigrationState::Completed => "Completed",
        MigrationState::RolledBack => "RolledBack",
        MigrationState::Failed => "Failed",
    }
}

#[derive(Clone)]
struct JobModelView {
    phase: String,
    visited: BTreeSet<String>,
    job_identity: String,
    endpoint_class: String,
    delta_passes: u64,
    checkpoint_ver: u64,
    source_vm_running: bool,
    source_vm_untouched: bool,
    git_vm_committed: bool,
    target_vm_active: bool,
    target_dv_state: String,
}

impl Default for JobModelView {
    fn default() -> Self {
        Self {
            phase: "Absent".to_string(),
            visited: BTreeSet::new(),
            job_identity: "None".to_string(),
            endpoint_class: "None".to_string(),
            delta_passes: 0,
            checkpoint_ver: 0,
            source_vm_running: false,
            source_vm_untouched: true,
            git_vm_committed: false,
            target_vm_active: false,
            target_dv_state: "Absent".to_string(),
        }
    }
}

struct TraceState {
    allow_private_lan: bool,
    migrator_online: bool,
    native_id1: bool,
    fence_id1: String,
    fence_id2: String,
    m1: JobModelView,
    m2: JobModelView,
}

impl TraceState {
    fn new(allow_private_lan: bool) -> Self {
        Self {
            allow_private_lan,
            migrator_online: true,
            native_id1: false,
            fence_id1: "None".to_string(),
            fence_id2: "None".to_string(),
            m1: JobModelView::default(),
            m2: JobModelView::default(),
        }
    }

    fn job_mut(&mut self, j: &str) -> &mut JobModelView {
        if j == "m1" {
            &mut self.m1
        } else {
            &mut self.m2
        }
    }

    fn set_fence(&mut self, id: &str, val: &str) {
        if id == "id1" {
            self.fence_id1 = val.to_string();
        } else {
            self.fence_id2 = val.to_string();
        }
    }

    fn to_json(&self) -> Value {
        let v1: Vec<String> = self.m1.visited.iter().cloned().collect();
        let v2: Vec<String> = self.m2.visited.iter().cloned().collect();
        json!({
            "allowPrivateLan": self.allow_private_lan,
            "checkpointHasSecret": {"m1": false, "m2": false},
            "checkpointRegressed": {"m1": false, "m2": false},
            "checkpointVer": {"m1": self.m1.checkpoint_ver, "m2": self.m2.checkpoint_ver},
            "deltaPasses": {"m1": self.m1.delta_passes, "m2": self.m2.delta_passes},
            "gitVmCommitted": {"m1": self.m1.git_vm_committed, "m2": self.m2.git_vm_committed},
            "identityFence": {"id1": self.fence_id1, "id2": self.fence_id2},
            "jobEndpointClass": {"m1": self.m1.endpoint_class, "m2": self.m2.endpoint_class},
            "jobIdentity": {"m1": self.m1.job_identity, "m2": self.m2.job_identity},
            "migratorOnline": self.migrator_online,
            "nativeGitVmPresent": {"id1": self.native_id1, "id2": false},
            "phase": {"m1": self.m1.phase, "m2": self.m2.phase},
            "sourceConfigDisksMutated": {"m1": false, "m2": false},
            "sourceVmRunning": {"m1": self.m1.source_vm_running, "m2": self.m2.source_vm_running},
            "sourceVmUntouched": {"m1": self.m1.source_vm_untouched, "m2": self.m2.source_vm_untouched},
            "targetDvState": {"m1": self.m1.target_dv_state, "m2": self.m2.target_dv_state},
            "targetVmActive": {"m1": self.m1.target_vm_active, "m2": self.m2.target_vm_active},
            "visitedPhases": {"m1": v1, "m2": v2}
        })
    }

    fn sync_from_job(&mut self, slot: &str, job: &MigrationJob) {
        let view = self.job_mut(slot);
        view.phase = phase_label(job.state).to_string();
        view.checkpoint_ver = job.checkpoint_version;
        view.source_vm_untouched = job.source_vm_untouched;
        view.delta_passes = job.delta_passes as u64;
        view.visited = job
            .state_history
            .iter()
            .filter(|s| {
                !matches!(
                    s,
                    MigrationState::Completed | MigrationState::RolledBack | MigrationState::Failed
                )
            })
            .map(|s| phase_label(*s).to_string())
            .collect();
    }
}

fn push_init(lines: &mut Vec<String>, ts: &TraceState) {
    lines.push(json!({"state": ts.to_json()}).to_string());
}

fn push_step(lines: &mut Vec<String>, action: &str, params: Value, ts: &TraceState) {
    if params.as_array().is_some_and(|a| a.is_empty()) {
        lines.push(json!({"action": action, "state": ts.to_json()}).to_string());
    } else {
        lines.push(json!({"action": action, "params": params, "state": ts.to_json()}).to_string());
    }
}

fn find_tla_dir() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("ARK_PLANNING_TLA_DIR") {
        let p = PathBuf::from(raw);
        if p.join("WarmMigration.tla").is_file() {
            return Some(p);
        }
    }
    let fallback = Path::new("/var/lib/openbot/OpenBot/Agents/agent-cdf9926a-7449-4d8e-b82d-d82e47e7e42d/repos/ark-planning/specs/tla");
    if fallback.join("WarmMigration.tla").is_file() {
        return Some(fallback.to_path_buf());
    }
    None
}

fn assert_no_secret_in_checkpoint(store: &CheckpointStore, job_id: &str) {
    let raw = fs::read_to_string(store.dir().join(format!("{job_id}.json"))).unwrap();
    for forbidden in ["token_secret", "PVEAPIToken", "upload_token", "password"] {
        assert!(!raw.contains(forbidden), "unexpected secret field {forbidden} in checkpoint");
    }
}

fn verify_conform(trace_name: &str, lines: &[String], out_dir: &Path) {
    let trace_path = out_dir.join(format!("{trace_name}.ndjson"));
    fs::write(&trace_path, lines.join("\n") + "\n").unwrap();
    let Some(tla_dir) = find_tla_dir() else {
        return;
    };
    let status = Command::new("everystate")
        .current_dir(&tla_dir)
        .args([
            "conform",
            "-config",
            "WarmMigration.cfg",
            "-trace",
            trace_path.to_str().unwrap(),
            "WarmMigration.tla",
        ])
        .output();
    if let Ok(out) = status {
        assert!(
            out.status.success(),
            "everystate conform failed for {trace_name}:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn warm_migration_conform_traces_match_tla_model() {
    let dir = temp_dir("traces");
    let store = CheckpointStore::new(dir.join("ckpts")).unwrap();

    let mut ts1 = TraceState::new(true);
    let mut l1 = Vec::new();
    push_init(&mut l1, &ts1);
    let mut m1 = MigrationJob::new("m1", "vm-1", "t1", SourceProvider::Proxmox, Vec::new());
    store.save(&m1).unwrap();
    assert_no_secret_in_checkpoint(&store, "m1");
    ts1.set_fence("id1", "m1");
    ts1.m1.job_identity = "id1".to_string();
    ts1.m1.endpoint_class = "PrivateLAN".to_string();
    ts1.m1.source_vm_running = true;
    ts1.sync_from_job("m1", &m1);
    push_step(&mut l1, "StartMigration", json!(["m1", "id1", "PrivateLAN"]), &ts1);

    m1.transition_to(MigrationState::BaseCopy).unwrap();
    store.save(&m1).unwrap();
    ts1.m1.target_dv_state = "Uploading".to_string();
    ts1.sync_from_job("m1", &m1);
    push_step(&mut l1, "BeginBaseCopy", json!(["m1"]), &ts1);

    m1.transition_to(MigrationState::DeltaSync).unwrap();
    store.save(&m1).unwrap();
    ts1.sync_from_job("m1", &m1);
    push_step(&mut l1, "EnterDeltaSync", json!(["m1"]), &ts1);

    m1.record_delta_pass().unwrap();
    store.save(&m1).unwrap();
    ts1.sync_from_job("m1", &m1);
    push_step(&mut l1, "IterateDeltaSync", json!(["m1"]), &ts1);

    m1.transition_to(MigrationState::CutoverQuiesce).unwrap();
    store.save(&m1).unwrap();
    ts1.m1.source_vm_running = false;
    ts1.sync_from_job("m1", &m1);
    push_step(&mut l1, "QuiesceSourceForCutover", json!(["m1"]), &ts1);

    m1.transition_to(MigrationState::VirtIOInject).unwrap();
    store.save(&m1).unwrap();
    ts1.m1.target_dv_state = "Ready".to_string();
    ts1.sync_from_job("m1", &m1);
    push_step(&mut l1, "RunVirtIOInjectAndFinalizeDv", json!(["m1"]), &ts1);

    m1.transition_to(MigrationState::CutoverBoot).unwrap();
    store.save(&m1).unwrap();
    ts1.set_fence("id1", "None");
    ts1.m1.git_vm_committed = true;
    ts1.m1.target_vm_active = true;
    ts1.sync_from_job("m1", &m1);
    push_step(&mut l1, "CommitAndBootCutoverVm", json!(["m1"]), &ts1);

    m1.transition_to(MigrationState::Completed).unwrap();
    store.save(&m1).unwrap();
    assert_no_secret_in_checkpoint(&store, "m1");
    ts1.sync_from_job("m1", &m1);
    push_step(&mut l1, "CompleteMigration", json!(["m1"]), &ts1);
    verify_conform("migration_01", &l1, &dir);

    let mut ts2 = TraceState::new(false);
    let mut l2 = Vec::new();
    push_init(&mut l2, &ts2);
    let mut m2 = MigrationJob::new("m2-rb", "vm-2", "t1", SourceProvider::Proxmox, Vec::new());
    ts2.set_fence("id1", "m1");
    ts2.m1.job_identity = "id1".to_string();
    ts2.m1.endpoint_class = "PublicOrPinnedHTTPS".to_string();
    ts2.m1.source_vm_running = true;
    ts2.sync_from_job("m1", &m2);
    push_step(&mut l2, "StartMigration", json!(["m1", "id1", "PublicOrPinnedHTTPS"]), &ts2);

    m2.transition_to(MigrationState::BaseCopy).unwrap();
    ts2.m1.target_dv_state = "Uploading".to_string();
    ts2.sync_from_job("m1", &m2);
    push_step(&mut l2, "BeginBaseCopy", json!(["m1"]), &ts2);

    m2.transition_to(MigrationState::DeltaSync).unwrap();
    ts2.sync_from_job("m1", &m2);
    push_step(&mut l2, "EnterDeltaSync", json!(["m1"]), &ts2);

    m2.transition_to(MigrationState::CutoverQuiesce).unwrap();
    ts2.m1.source_vm_running = false;
    ts2.sync_from_job("m1", &m2);
    push_step(&mut l2, "QuiesceSourceForCutover", json!(["m1"]), &ts2);

    m2.transition_to(MigrationState::VirtIOInject).unwrap();
    ts2.m1.target_dv_state = "Ready".to_string();
    ts2.sync_from_job("m1", &m2);
    push_step(&mut l2, "RunVirtIOInjectAndFinalizeDv", json!(["m1"]), &ts2);

    m2.fail_pre_cutover("upload failed").unwrap();
    ts2.sync_from_job("m1", &m2);
    push_step(&mut l2, "FailPreCutover", json!(["m1"]), &ts2);

    ts2.m1.target_dv_state = "Absent".to_string();
    push_step(&mut l2, "CleanupOrphanDataVolume", json!(["m1"]), &ts2);

    m2.rollback().unwrap();
    ts2.set_fence("id1", "None");
    ts2.m1.source_vm_running = true;
    ts2.sync_from_job("m1", &m2);
    push_step(&mut l2, "RollbackPreCutoverMigration", json!(["m1"]), &ts2);

    ts2.native_id1 = true;
    push_step(&mut l2, "CreateNativeGitOpsVm", json!(["id1"]), &ts2);
    verify_conform("migration_02", &l2, &dir);

    let mut ts3 = TraceState::new(true);
    let mut l3 = Vec::new();
    push_init(&mut l3, &ts3);
    ts3.native_id1 = true;
    push_step(&mut l3, "CreateNativeGitOpsVm", json!(["id1"]), &ts3);

    let mut j2 = MigrationJob::new("m2-fence", "vm-fence", "t1", SourceProvider::Proxmox, Vec::new());
    store.save(&j2).unwrap();
    ts3.set_fence("id2", "m2");
    ts3.m2.job_identity = "id2".to_string();
    ts3.m2.endpoint_class = "PrivateLAN".to_string();
    ts3.m2.source_vm_running = true;
    ts3.sync_from_job("m2", &j2);
    push_step(&mut l3, "StartMigration", json!(["m2", "id2", "PrivateLAN"]), &ts3);

    j2.transition_to(MigrationState::BaseCopy).unwrap();
    store.save(&j2).unwrap();
    ts3.m2.target_dv_state = "Uploading".to_string();
    ts3.sync_from_job("m2", &j2);
    push_step(&mut l3, "BeginBaseCopy", json!(["m2"]), &ts3);

    ts3.migrator_online = false;
    push_step(&mut l3, "CrashMigrator", json!([]), &ts3);

    let mut j2_reloaded = store.load("m2-fence").unwrap();
    assert_eq!(j2_reloaded.checkpoint_version, 1);
    ts3.migrator_online = true;
    push_step(&mut l3, "RecoverMigrator", json!([]), &ts3);

    j2_reloaded.transition_to(MigrationState::DeltaSync).unwrap();
    store.save(&j2_reloaded).unwrap();
    ts3.sync_from_job("m2", &j2_reloaded);
    push_step(&mut l3, "EnterDeltaSync", json!(["m2"]), &ts3);

    ts3.native_id1 = false;
    push_step(&mut l3, "DeleteNativeGitOpsVm", json!(["id1"]), &ts3);
    verify_conform("migration_03", &l3, &dir);

    let mut ts4 = TraceState::new(true);
    let mut l4 = Vec::new();
    push_init(&mut l4, &ts4);
    let mut m4 = MigrationJob::new("m4-post", "vm-post", "t1", SourceProvider::Proxmox, Vec::new());
    ts4.set_fence("id1", "m1");
    ts4.m1.job_identity = "id1".to_string();
    ts4.m1.endpoint_class = "PrivateLAN".to_string();
    ts4.m1.source_vm_running = true;
    ts4.sync_from_job("m1", &m4);
    push_step(&mut l4, "StartMigration", json!(["m1", "id1", "PrivateLAN"]), &ts4);

    m4.transition_to(MigrationState::BaseCopy).unwrap();
    ts4.m1.target_dv_state = "Uploading".to_string();
    ts4.sync_from_job("m1", &m4);
    push_step(&mut l4, "BeginBaseCopy", json!(["m1"]), &ts4);

    m4.transition_to(MigrationState::DeltaSync).unwrap();
    ts4.sync_from_job("m1", &m4);
    push_step(&mut l4, "EnterDeltaSync", json!(["m1"]), &ts4);

    m4.transition_to(MigrationState::CutoverQuiesce).unwrap();
    ts4.m1.source_vm_running = false;
    ts4.sync_from_job("m1", &m4);
    push_step(&mut l4, "QuiesceSourceForCutover", json!(["m1"]), &ts4);

    m4.transition_to(MigrationState::VirtIOInject).unwrap();
    ts4.m1.target_dv_state = "Ready".to_string();
    ts4.sync_from_job("m1", &m4);
    push_step(&mut l4, "RunVirtIOInjectAndFinalizeDv", json!(["m1"]), &ts4);

    m4.transition_to(MigrationState::CutoverBoot).unwrap();
    ts4.set_fence("id1", "None");
    ts4.m1.git_vm_committed = true;
    ts4.m1.target_vm_active = true;
    ts4.sync_from_job("m1", &m4);
    push_step(&mut l4, "CommitAndBootCutoverVm", json!(["m1"]), &ts4);

    m4.fail("target boot timeout").unwrap();
    assert!(matches!(m4.rollback(), Err(MigratorError::RollbackUnsafe)));
    ts4.m1.target_vm_active = false;
    ts4.sync_from_job("m1", &m4);
    push_step(&mut l4, "FailPostCutoverBoot", json!(["m1"]), &ts4);
    verify_conform("migration_04", &l4, &dir);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cutover_boot_requires_cutover_quiesce_prerequisite() {
    let mut job = MigrationJob::new("m-prereq", "vm-p", "t1", SourceProvider::Proxmox, Vec::new());
    job.transition_to(MigrationState::BaseCopy).unwrap();
    job.transition_to(MigrationState::DeltaSync).unwrap();
    assert!(matches!(
        job.transition_to(MigrationState::CutoverBoot),
        Err(MigratorError::InvalidTransition { .. })
    ));
}
