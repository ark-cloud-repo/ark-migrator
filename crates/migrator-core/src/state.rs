use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::MigratorError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationState {
    Inventory,
    BaseCopy,
    DeltaSync,
    CutoverQuiesce,
    #[serde(rename = "virtio_inject")]
    VirtIOInject,
    CutoverBoot,
    Completed,
    RolledBack,
    Failed,
}

impl MigrationState {
    pub fn is_pre_cutover(self) -> bool {
        matches!(
            self,
            Self::Inventory
                | Self::BaseCopy
                | Self::DeltaSync
                | Self::CutoverQuiesce
                | Self::VirtIOInject
        )
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::RolledBack)
    }

    pub fn can_transition(self, next: Self) -> bool {
        match (self, next) {
            (Self::Inventory, Self::BaseCopy | Self::RolledBack | Self::Failed) => true,
            (Self::BaseCopy, Self::DeltaSync | Self::RolledBack | Self::Failed) => true,
            (
                Self::DeltaSync,
                Self::DeltaSync | Self::CutoverQuiesce | Self::RolledBack | Self::Failed,
            ) => true,
            (Self::CutoverQuiesce, Self::VirtIOInject | Self::RolledBack | Self::Failed) => true,
            (Self::VirtIOInject, Self::CutoverBoot | Self::RolledBack | Self::Failed) => true,
            (Self::CutoverBoot, Self::Completed | Self::RolledBack | Self::Failed) => true,
            (Self::Failed, Self::RolledBack) => true,
            _ => false,
        }
    }

    pub fn transition_to(&mut self, next: Self) -> Result<(), MigratorError> {
        if !self.can_transition(next) {
            return Err(MigratorError::InvalidTransition {
                from: self.to_string(),
                to: next.to_string(),
            });
        }
        *self = next;
        Ok(())
    }
}

impl fmt::Display for MigrationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Inventory => "inventory",
            Self::BaseCopy => "base_copy",
            Self::DeltaSync => "delta_sync",
            Self::CutoverQuiesce => "cutover_quiesce",
            Self::VirtIOInject => "virtio_inject",
            Self::CutoverBoot => "cutover_boot",
            Self::Completed => "completed",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
        };
        f.write_str(label)
    }
}
