use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum InjectorError {
    #[error("invalid virt-v2v plan: {0}")]
    InvalidPlan(String),

    #[error("virtio-win ISO path is required for Windows guest injection")]
    MissingVirtioWinIso,

    #[error("invalid MAC address: {0}")]
    InvalidMacAddress(String),

    #[error("NIC count mismatch: source={source_count}, target={target_count}")]
    NicCountMismatch {
        source_count: usize,
        target_count: usize,
    },

    #[error("NIC MAC address mismatch: missing or unexpected MAC {mac}")]
    MacAddressMismatch { mac: String },

    #[error("NIC {mac} static IP mismatch: source={source_ips:?}, target={target_ips:?}")]
    StaticIpMismatch {
        mac: String,
        source_ips: Vec<String>,
        target_ips: Vec<String>,
    },

    #[error("NIC {mac} VLAN mismatch: source={source_vlan:?}, target={target_vlan:?}")]
    VlanMismatch {
        mac: String,
        source_vlan: Option<u32>,
        target_vlan: Option<u32>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestOsFamily {
    Linux,
    Windows,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtV2VPlan {
    pub disk_path: PathBuf,
    pub guest_os: GuestOsFamily,
    pub virtio_win_iso: Option<PathBuf>,
    pub network_bridge: Option<String>,
    pub output_dir: Option<PathBuf>,
    pub root_device: Option<String>,
    pub in_place: bool,
    pub verbose: bool,
    #[serde(default)]
    pub mac_bridges: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtV2VCommand {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

pub fn build_command_args(plan: &VirtV2VPlan) -> Result<VirtV2VCommand, InjectorError> {
    if plan.disk_path.as_os_str().is_empty() {
        return Err(InjectorError::InvalidPlan(
            "disk_path is required".to_string(),
        ));
    }

    let mut env = Vec::new();
    if plan.guest_os == GuestOsFamily::Windows {
        let iso = plan
            .virtio_win_iso
            .as_ref()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(InjectorError::MissingVirtioWinIso)?;
        env.push((
            "VIRTIO_WIN".to_string(),
            iso.to_string_lossy().into_owned(),
        ));
    }

    let program = if plan.in_place {
        "virt-v2v-in-place".to_string()
    } else {
        "virt-v2v".to_string()
    };

    let mut args = vec![
        "-i".to_string(),
        "disk".to_string(),
        plan.disk_path.to_string_lossy().into_owned(),
    ];

    if !plan.in_place {
        let out_dir = plan
            .output_dir
            .as_ref()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                InjectorError::InvalidPlan(
                    "output_dir is required when in_place is false".to_string(),
                )
            })?;
        args.push("-o".to_string());
        args.push("local".to_string());
        args.push("-os".to_string());
        args.push(out_dir.to_string_lossy().into_owned());
        args.push("-of".to_string());
        args.push("raw".to_string());
    }

    if let Some(root) = &plan.root_device {
        if !root.trim().is_empty() {
            args.push("--root".to_string());
            args.push(root.trim().to_string());
        }
    }

    if let Some(bridge) = &plan.network_bridge {
        if !bridge.trim().is_empty() {
            args.push("--bridge".to_string());
            args.push(bridge.trim().to_string());
        }
    }

    for (mac, bridge) in &plan.mac_bridges {
        let norm = IdentityPreserver::normalize_mac(mac)?;
        args.push("--mac".to_string());
        args.push(format!("{norm}:bridge:{}", bridge.trim()));
    }

    if plan.verbose {
        args.push("-v".to_string());
        args.push("-x".to_string());
    }

    Ok(VirtV2VCommand { program, args, env })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicIdentity {
    pub mac_address: String,
    pub static_ips: Vec<String>,
    pub vlan_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmIdentity {
    pub vm_id: String,
    pub nics: Vec<NicIdentity>,
}

pub struct IdentityPreserver;

impl IdentityPreserver {
    pub fn normalize_mac(raw: &str) -> Result<String, InjectorError> {
        let cleaned = raw.trim().replace('-', ":");
        let octets: Vec<&str> = cleaned.split(':').collect();
        if octets.len() != 6 || octets.iter().any(|o| o.len() != 2 || !o.chars().all(|c| c.is_ascii_hexdigit())) {
            return Err(InjectorError::InvalidMacAddress(raw.to_string()));
        }
        Ok(octets
            .into_iter()
            .map(|o| o.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(":"))
    }

    pub fn validate(source: &VmIdentity, target: &VmIdentity) -> Result<(), InjectorError> {
        if source.nics.len() != target.nics.len() {
            return Err(InjectorError::NicCountMismatch {
                source_count: source.nics.len(),
                target_count: target.nics.len(),
            });
        }

        let mut target_map: BTreeMap<String, &NicIdentity> = BTreeMap::new();
        for nic in &target.nics {
            let mac = Self::normalize_mac(&nic.mac_address)?;
            target_map.insert(mac, nic);
        }
        if target_map.len() != target.nics.len() {
            return Err(InjectorError::InvalidPlan(
                "duplicate MAC address in target VM".to_string(),
            ));
        }

        for src_nic in &source.nics {
            let mac = Self::normalize_mac(&src_nic.mac_address)?;
            let tgt_nic = target_map
                .get(&mac)
                .ok_or_else(|| InjectorError::MacAddressMismatch { mac: mac.clone() })?;

            if src_nic.vlan_id != tgt_nic.vlan_id {
                return Err(InjectorError::VlanMismatch {
                    mac,
                    source_vlan: src_nic.vlan_id,
                    target_vlan: tgt_nic.vlan_id,
                });
            }

            let src_ips: BTreeSet<String> = src_nic
                .static_ips
                .iter()
                .map(|ip| ip.trim().to_string())
                .collect();
            let tgt_ips: BTreeSet<String> = tgt_nic
                .static_ips
                .iter()
                .map(|ip| ip.trim().to_string())
                .collect();

            if src_ips != tgt_ips {
                return Err(InjectorError::StaticIpMismatch {
                    mac,
                    source_ips: src_ips.into_iter().collect(),
                    target_ips: tgt_ips.into_iter().collect(),
                });
            }
        }

        Ok(())
    }
}
