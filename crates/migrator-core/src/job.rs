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
    OpenStack,
    Proxmox,
    Nbd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskMigrationSpec {
    pub disk_id: String,
    pub source_uri: String,
    pub target_uri: String,
    pub size_bytes: u64,
    pub expected_sha256: Option<String>,
    pub transferred_bytes: u64,
    pub extents: Vec<DiskExtent>,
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
        }
        if next == MigrationState::RolledBack && !self.source_vm_untouched {
            return Err(MigratorError::RollbackUnsafe);
        }
        self.state.transition_to(next)?;
        self.state_history.push(next);
        self.checkpoint_version += 1;
        self.updated_at_epoch_s = epoch_now_s();
        Ok(())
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
