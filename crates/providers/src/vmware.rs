use std::path::PathBuf;

use migrator_core::DiskExtent;
use serde::{Deserialize, Serialize};

use crate::error::ProviderError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcenterDisk {
    pub key: i32,
    pub label: String,
    pub vmdk_path: String,
    pub capacity_bytes: u64,
    pub thin_provisioned: bool,
    pub change_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcenterNic {
    pub label: String,
    pub mac_address: String,
    pub portgroup: String,
    pub vlan_id: Option<u32>,
    pub static_ips: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcenterVm {
    pub moref: String,
    pub name: String,
    pub guest_os_id: String,
    pub cpu_count: u32,
    pub memory_mib: u64,
    pub snapshot_moref: Option<String>,
    pub disks: Vec<VcenterDisk>,
    pub nics: Vec<VcenterNic>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcenterInventory {
    pub vcenter_host: String,
    pub datacenter: String,
    pub vms: Vec<VcenterVm>,
}

impl VcenterInventory {
    pub fn find_vm_by_moref(&self, moref: &str) -> Option<&VcenterVm> {
        self.vms.iter().find(|vm| vm.moref == moref)
    }

    pub fn find_vm_by_name(&self, name: &str) -> Option<&VcenterVm> {
        self.vms.iter().find(|vm| vm.name == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedDiskArea {
    #[serde(alias = "start")]
    pub start_offset: u64,
    pub length: u64,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CbtEnvelope {
    Wrapped {
        #[serde(rename = "changedArea", alias = "changed_areas")]
        changed_area: Vec<ChangedDiskArea>,
    },
    List(Vec<ChangedDiskArea>),
}

pub fn parse_cbt_changed_areas(json_str: &str) -> Result<Vec<DiskExtent>, ProviderError> {
    let parsed: CbtEnvelope = serde_json::from_str(json_str)?;
    let areas = match parsed {
        CbtEnvelope::Wrapped { changed_area } => changed_area,
        CbtEnvelope::List(items) => items,
    };
    let mut extents = Vec::with_capacity(areas.len());
    for area in areas {
        if area.length == 0 {
            return Err(ProviderError::InvalidCbt(format!(
                "zero-length CBT area at offset {}",
                area.start_offset
            )));
        }
        extents.push(DiskExtent {
            offset: area.start_offset,
            length: area.length,
            dirty: true,
        });
    }
    extents.sort_by_key(|e| e.offset);
    Ok(extents)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VddkNbdConfig {
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password_secret: String,
    pub thumbprint: String,
    pub libdir: PathBuf,
    pub vm_moref: String,
    pub snapshot_moref: String,
    pub vmdk_path: String,
    pub socket_path: PathBuf,
    pub read_only: bool,
}

pub fn build_nbdkit_vddk_args(cfg: &VddkNbdConfig) -> Result<Vec<String>, ProviderError> {
    if cfg.server.trim().is_empty()
        || cfg.thumbprint.trim().is_empty()
        || cfg.vm_moref.trim().is_empty()
        || cfg.snapshot_moref.trim().is_empty()
        || cfg.vmdk_path.trim().is_empty()
    {
        return Err(ProviderError::InvalidVddkConfig(
            "server, thumbprint, vm_moref, snapshot_moref, and vmdk_path are required".to_string(),
        ));
    }

    let mut args = vec!["--foreground".to_string()];
    if cfg.read_only {
        args.push("--readonly".to_string());
    }
    args.push("--unix".to_string());
    args.push(cfg.socket_path.to_string_lossy().into_owned());
    args.push("vddk".to_string());
    args.push(format!("server={}", cfg.server));
    args.push(format!("port={}", cfg.port));
    args.push(format!("user={}", cfg.username));
    args.push(format!("password={}", cfg.password_secret));
    args.push(format!("thumbprint={}", cfg.thumbprint));
    args.push(format!("libdir={}", cfg.libdir.to_string_lossy()));
    args.push(format!("vm=moref={}", cfg.vm_moref));
    args.push(format!("snapshot={}", cfg.snapshot_moref));
    args.push(format!("file={}", cfg.vmdk_path));
    Ok(args)
}
