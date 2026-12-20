use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::MigratorError;
use crate::state::MigrationState;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskExtent {
    pub offset: u64,
    pub length: u64,
    pub dirty: bool,
}

impl DiskExtent {
    pub fn end(&self) -> Option<u64> {
        self.offset.checked_add(self.length)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceProvider {
    Vmware,
    #[serde(rename = "openstack", alias = "open_stack")]
    OpenStack,
    Proxmox,
    Nbd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskMigrationSpec {
    pub disk_id: String,
    pub source_uri: String,
    #[serde(default)]
    pub target_uri: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub transferred_bytes: u64,
    #[serde(default)]
    pub extents: Vec<DiskExtent>,
    #[serde(default)]
    pub scanned_bytes: u64,
    #[serde(default)]
    pub zero_chunks_skipped: u64,
    #[serde(default)]
    pub sha256_checksum: Option<String>,
    #[serde(default)]
    pub target_datavolume: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationJob {
    pub id: String,
    pub name: String,
    pub tenant_id: String,
    pub provider: SourceProvider,
    pub state: MigrationState,
    pub state_history: Vec<MigrationState>,
    pub source_vm_untouched: bool,
    pub disks: Vec<DiskMigrationSpec>,
    pub checkpoint_version: u64,
    pub error_message: Option<String>,
    pub created_at_epoch_s: u64,
    pub updated_at_epoch_s: u64,
    #[serde(default)]
    pub source_endpoint: Option<String>,
    #[serde(default)]
    pub source_node: Option<String>,
    #[serde(default)]
    pub source_vm_id: Option<String>,
    #[serde(default)]
    pub ready_for_cutover: bool,
    #[serde(default)]
    pub vcpu: u32,
    #[serde(default)]
    pub memory_mib: u64,
    #[serde(default)]
    pub target_storage_pool: Option<String>,
    #[serde(default)]
    pub target_workload_id: Option<String>,
    #[serde(default)]
    pub cutover_revision_id: Option<String>,
    #[serde(default)]
    pub delta_passes: u32,
}

impl MigrationJob {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        tenant_id: impl Into<String>,
        provider: SourceProvider,
        disks: Vec<DiskMigrationSpec>,
    ) -> Self {
        let now = epoch_now_s();
        Self {
            id: id.into(),
            name: name.into(),
            tenant_id: tenant_id.into(),
            provider,
            state: MigrationState::Inventory,
            state_history: vec![MigrationState::Inventory],
            source_vm_untouched: true,
            disks,
            checkpoint_version: 0,
            error_message: None,
            created_at_epoch_s: now,
            updated_at_epoch_s: now,
            source_endpoint: None,
            source_node: None,
            source_vm_id: None,
            ready_for_cutover: false,
            vcpu: 0,
            memory_mib: 0,
            target_storage_pool: None,
            target_workload_id: None,
            cutover_revision_id: None,
            delta_passes: 0,
        }
    }

    pub fn has_visited(&self, state: MigrationState) -> bool {
        self.state_history.contains(&state)
    }

    pub fn transition_to(&mut self, next: MigrationState) -> Result<(), MigratorError> {
        if !self.state.can_transition(next) {
            return Err(MigratorError::InvalidTransition {
                from: self.state.to_string(),
                to: next.to_string(),
            });
        }
        if next == MigrationState::CutoverBoot {
            for required in [
                MigrationState::BaseCopy,
                MigrationState::DeltaSync,
                MigrationState::CutoverQuiesce,
                MigrationState::VirtIOInject,
            ] {
                if !self.has_visited(required) {
                    return Err(MigratorError::MissingPrerequisite {
                        phase: required.to_string(),
                        target: next.to_string(),
                    });
                }
            }
            self.source_vm_untouched = false;
            self.ready_for_cutover = false;
        }
        if next == MigrationState::RolledBack && !self.source_vm_untouched {
            return Err(MigratorError::RollbackUnsafe);
        }
        self.state.transition_to(next)?;
        self.state_history.push(next);
        if next == MigrationState::DeltaSync {
            self.ready_for_cutover = true;
        } else if next != MigrationState::DeltaSync {
            self.ready_for_cutover = false;
        }
        self.checkpoint_version += 1;
        self.updated_at_epoch_s = epoch_now_s();
        Ok(())
    }

    pub fn record_delta_pass(&mut self) -> Result<(), MigratorError> {
        if self.state != MigrationState::DeltaSync {
            return Err(MigratorError::InvalidTransition {
                from: self.state.to_string(),
                to: MigrationState::DeltaSync.to_string(),
            });
        }
        self.delta_passes += 1;
        self.checkpoint_version += 1;
        self.ready_for_cutover = true;
        self.updated_at_epoch_s = epoch_now_s();
        Ok(())
    }

    pub fn mark_booted(
        &mut self,
        target_workload_id: String,
        cutover_revision_id: String,
    ) -> Result<(), MigratorError> {
        if self.state == MigrationState::VirtIOInject {
            self.transition_to(MigrationState::CutoverBoot)?;
        }
        if self.state != MigrationState::CutoverBoot {
            return Err(MigratorError::InvalidTransition {
                from: self.state.to_string(),
                to: MigrationState::Completed.to_string(),
            });
        }
        self.target_workload_id = Some(target_workload_id);
        self.cutover_revision_id = Some(cutover_revision_id);
        self.transition_to(MigrationState::Completed)
    }

    pub fn fail_pre_cutover(&mut self, reason: impl Into<String>) -> Result<(), MigratorError> {
        if !self.state.is_pre_cutover() {
            return Err(MigratorError::InvalidTransition {
                from: self.state.to_string(),
                to: MigrationState::Failed.to_string(),
            });
        }
        self.error_message = Some(reason.into());
        self.transition_to(MigrationState::Failed)
    }

    pub fn fail(&mut self, reason: impl Into<String>) -> Result<(), MigratorError> {
        self.error_message = Some(reason.into());
        self.transition_to(MigrationState::Failed)
    }

    pub fn rollback(&mut self) -> Result<(), MigratorError> {
        if !self.source_vm_untouched {
            return Err(MigratorError::RollbackUnsafe);
        }
        self.transition_to(MigrationState::RolledBack)
    }
}

fn epoch_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
