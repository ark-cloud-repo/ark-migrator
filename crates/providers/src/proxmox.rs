use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::ProviderError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxmoxNic {
    pub interface: String,
    pub model: String,
    pub mac_address: String,
    pub bridge: String,
    pub vlan_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxmoxDisk {
    pub interface: String,
    pub storage: String,
    pub volume_id: String,
    pub size_bytes: u64,
    pub format: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxmoxVmConfig {
    pub name: Option<String>,
    pub cores: u32,
    pub memory_mib: u64,
    pub ostype: Option<String>,
    #[serde(default)]
    pub bios: Option<String>,
    pub nics: Vec<ProxmoxNic>,
    pub disks: Vec<ProxmoxDisk>,
}

pub fn parse_proxmox_vm_config(api_json: &str) -> Result<ProxmoxVmConfig, ProviderError> {
    let root: Value = serde_json::from_str(api_json)?;
    let data = match root.get("data") {
        Some(inner) => inner,
        None => &root,
    };
    let obj = data.as_object().ok_or_else(|| {
        ProviderError::InvalidProxmoxConfig("expected JSON object in data".to_string())
    })?;

    let sorted: BTreeMap<&String, &Value> = obj.iter().collect();
    let name = sorted
        .get(&"name".to_string())
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let ostype = sorted
        .get(&"ostype".to_string())
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let bios = sorted
        .get(&"bios".to_string())
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let cores = sorted
        .get(&"cores".to_string())
        .copied()
        .and_then(value_to_u64)
        .unwrap_or(1) as u32;
    let memory_mib = sorted
        .get(&"memory".to_string())
        .copied()
        .and_then(value_to_u64)
        .unwrap_or(1024);

    let mut nics = Vec::new();
    let mut disks = Vec::new();

    for (key, val) in sorted {
        let Some(raw) = val.as_str() else {
            continue;
        };
        if is_nic_key(key) {
            nics.push(parse_nic_spec(key, raw)?);
        } else if is_disk_key(key) && !raw.contains("media=cdrom") {
            disks.push(parse_disk_spec(key, raw)?);
        }
    }

    Ok(ProxmoxVmConfig {
        name,
        cores,
        memory_mib,
        ostype,
        bios,
        nics,
        disks,
    })
}

fn value_to_u64(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    v.as_str().and_then(|s| s.parse::<u64>().ok())
}

fn is_nic_key(key: &str) -> bool {
    key.strip_prefix("net")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

fn is_disk_key(key: &str) -> bool {
    for prefix in ["scsi", "virtio", "sata", "ide"] {
        if let Some(rest) = key.strip_prefix(prefix) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

fn parse_nic_spec(interface: &str, raw: &str) -> Result<ProxmoxNic, ProviderError> {
    let mut model = String::new();
    let mut mac_address = String::new();
    let mut bridge = String::new();
    let mut vlan_id = None;

    for part in raw.split(',') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k.trim() {
            "virtio" | "e1000" | "e1000e" | "vmxnet3" | "rtl8139" => {
                model = k.trim().to_string();
                mac_address = v.trim().to_ascii_lowercase();
            }
            "model" => model = v.trim().to_string(),
            "macaddr" => mac_address = v.trim().to_ascii_lowercase(),
            "bridge" => bridge = v.trim().to_string(),
            "tag" => {
                let parsed = v.trim().parse::<u32>().map_err(|_| {
                    ProviderError::InvalidProxmoxConfig(format!("invalid vlan tag {v}"))
                })?;
                vlan_id = Some(parsed);
            }
            _ => {}
        }
    }

    if mac_address.is_empty() || bridge.is_empty() {
        return Err(ProviderError::InvalidProxmoxConfig(format!(
            "nic {interface} missing mac or bridge: {raw}"
        )));
    }
    if model.is_empty() {
        model = "virtio".to_string();
    }

    Ok(ProxmoxNic {
        interface: interface.to_string(),
        model,
        mac_address,
        bridge,
        vlan_id,
    })
}

fn parse_disk_spec(interface: &str, raw: &str) -> Result<ProxmoxDisk, ProviderError> {
    let mut parts = raw.split(',');
    let first = parts.next().unwrap_or("");
    let (storage, volume_id) = first.split_once(':').ok_or_else(|| {
        ProviderError::InvalidProxmoxConfig(format!("disk {interface} missing storage:volume: {raw}"))
    })?;

    let mut size_bytes = 0u64;
    let mut format = None;
    for part in parts {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k.trim() {
            "size" => size_bytes = parse_proxmox_size(v.trim())?,
            "format" => format = Some(v.trim().to_string()),
            _ => {}
        }
    }

    Ok(ProxmoxDisk {
        interface: interface.to_string(),
        storage: storage.trim().to_string(),
        volume_id: volume_id.trim().to_string(),
        size_bytes,
        format,
    })
}

fn parse_proxmox_size(raw: &str) -> Result<u64, ProviderError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(ProviderError::InvalidProxmoxConfig("empty disk size".to_string()));
    }
    let (num_str, mult) = match s.chars().last() {
        Some('K') | Some('k') => (&s[..s.len() - 1], 1024u64),
        Some('M') | Some('m') => (&s[..s.len() - 1], 1024u64 * 1024),
        Some('G') | Some('g') => (&s[..s.len() - 1], 1024u64 * 1024 * 1024),
        Some('T') | Some('t') => (&s[..s.len() - 1], 1024u64 * 1024 * 1024 * 1024),
        _ => (s, 1u64),
    };
    let val = num_str.parse::<u64>().map_err(|_| {
        ProviderError::InvalidProxmoxConfig(format!("invalid disk size: {raw}"))
    })?;
    Ok(val.saturating_mul(mult))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveMirrorStep {
    pub vm_id: u32,
    pub device: String,
    pub target_nbd_uri: String,
    pub size_bytes: u64,
    pub qmp_drive_mirror: Value,
    pub qmp_block_job_complete: Value,
}

pub fn plan_drive_mirror(
    vm_id: u32,
    config: &ProxmoxVmConfig,
    nbd_target_host: &str,
    nbd_port_base: u16,
) -> Result<Vec<DriveMirrorStep>, ProviderError> {
    if nbd_target_host.trim().is_empty() {
        return Err(ProviderError::InvalidProxmoxConfig(
            "nbd_target_host is required".to_string(),
        ));
    }
    let mut steps = Vec::with_capacity(config.disks.len());
    for (idx, disk) in config.disks.iter().enumerate() {
        let port = nbd_port_base + idx as u16;
        let export = format!("vm-{vm_id}-{}", disk.interface);
        let device = format!("drive-{}", disk.interface);
        let target_nbd_uri = format!("nbd://{nbd_target_host}:{port}/{export}");

        let qmp_drive_mirror = json!({
            "execute": "drive-mirror",
            "arguments": {
                "device": device,
                "target": target_nbd_uri,
                "sync": "full",
                "format": "nbd",
                "mode": "existing"
            }
        });
        let qmp_block_job_complete = json!({
            "execute": "block-job-complete",
            "arguments": {
                "device": format!("drive-{}", disk.interface)
            }
        });

        steps.push(DriveMirrorStep {
            vm_id,
            device: format!("drive-{}", disk.interface),
            target_nbd_uri,
            size_bytes: disk.size_bytes,
            qmp_drive_mirror,
            qmp_block_job_complete,
        });
    }
    Ok(steps)
}
