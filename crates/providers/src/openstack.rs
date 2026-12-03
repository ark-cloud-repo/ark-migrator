use std::collections::HashMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::ProviderError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutronNetwork {
    pub id: String,
    pub name: String,
    pub tenant_id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub admin_state_up: bool,
    #[serde(default)]
    pub shared: bool,
    #[serde(default)]
    pub external: bool,
    pub provider_segmentation_id: Option<u32>,
    pub provider_network_type: Option<String>,
    pub cidr_block: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutronSubnet {
    pub id: String,
    pub name: String,
    pub tenant_id: String,
    pub network_id: String,
    pub cidr: String,
    pub gateway_ip: Option<String>,
    #[serde(default = "default_ipv4")]
    pub ip_version: u8,
    #[serde(default = "default_true")]
    pub enable_dhcp: bool,
}

fn default_ipv4() -> u8 {
    4
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutronSecurityGroupRule {
    pub id: String,
    pub direction: String,
    pub ethertype: String,
    pub protocol: Option<String>,
    pub port_range_min: Option<u16>,
    pub port_range_max: Option<u16>,
    pub remote_ip_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutronSecurityGroup {
    pub id: String,
    pub name: String,
    pub tenant_id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub rules: Vec<NeutronSecurityGroupRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionOperation {
    pub operation_id: String,
    pub action: String,
    pub kind: String,
    pub tenant_id: String,
    pub target_name: String,
    pub spec: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionRequest {
    pub mode: String,
    pub comment: String,
    pub operations: Vec<TransactionOperation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutronBundle {
    pub tenant_id: String,
    pub networks: Vec<NeutronNetwork>,
    pub subnets: Vec<NeutronSubnet>,
    #[serde(default)]
    pub security_groups: Vec<NeutronSecurityGroup>,
}

pub fn translate_neutron_to_ark(
    tenant_id: &str,
    networks: &[NeutronNetwork],
    subnets: &[NeutronSubnet],
    security_groups: &[NeutronSecurityGroup],
) -> Result<TransactionRequest, ProviderError> {
    let default_tenant = if tenant_id.trim().is_empty() {
        "system"
    } else {
        tenant_id.trim()
    };

    let mut net_map: HashMap<&str, &NeutronNetwork> = HashMap::with_capacity(networks.len());
    let mut net_target_names: HashMap<&str, String> = HashMap::with_capacity(networks.len());
    for net in networks {
        if net.id.trim().is_empty() {
            return Err(ProviderError::InvalidOpenStack(
                "neutron network id is required".to_string(),
            ));
        }
        let target = if net.name.trim().is_empty() {
            net.id.clone()
        } else {
            net.name.trim().to_string()
        };
        net_map.insert(net.id.as_str(), net);
        net_target_names.insert(net.id.as_str(), target);
    }

    let mut operations =
        Vec::with_capacity(networks.len() + subnets.len() + security_groups.len());

    for (idx, net) in networks.iter().enumerate() {
        let net_subnets: Vec<&NeutronSubnet> = subnets
            .iter()
            .filter(|s| s.network_id == net.id)
            .collect();
        let cidr_block = resolve_vpc_cidr(net, &net_subnets)?;
        let op_tenant = pick_tenant(&net.tenant_id, default_tenant);
        let target_name = net_target_names
            .get(net.id.as_str())
            .cloned()
            .unwrap_or_else(|| net.id.clone());

        operations.push(TransactionOperation {
            operation_id: format!("op-vpc-{}-{}", idx + 1, net.id),
            action: "OPERATION_ACTION_CREATE".to_string(),
            kind: "RESOURCE_KIND_VPC".to_string(),
            tenant_id: op_tenant,
            target_name,
            spec: json!({
                "cidr_block": cidr_block,
                "description": net.description,
            }),
        });
    }

    for (idx, sub) in subnets.iter().enumerate() {
        if sub.cidr.trim().is_empty() {
            return Err(ProviderError::InvalidOpenStack(format!(
                "subnet {} is missing cidr",
                sub.id
            )));
        }
        let parent_net = net_map.get(sub.network_id.as_str()).copied().ok_or_else(|| {
            ProviderError::InvalidOpenStack(format!(
                "subnet {} references unknown network {}",
                sub.id, sub.network_id
            ))
        })?;
        let vpc_id = net_target_names
            .get(sub.network_id.as_str())
            .cloned()
            .unwrap_or_else(|| sub.network_id.clone());
        let op_tenant = pick_tenant(&sub.tenant_id, default_tenant);
        let target_name = if sub.name.trim().is_empty() {
            sub.id.clone()
        } else {
            sub.name.trim().to_string()
        };
        let gateway_ip = sub.gateway_ip.clone().unwrap_or_default();
        let vlan_id = parent_net.provider_segmentation_id.unwrap_or(0);

        operations.push(TransactionOperation {
            operation_id: format!("op-subnet-{}-{}", idx + 1, sub.id),
            action: "OPERATION_ACTION_CREATE".to_string(),
            kind: "RESOURCE_KIND_SUBNET".to_string(),
            tenant_id: op_tenant,
            target_name,
            spec: json!({
                "vpc_id": vpc_id,
                "cidr_block": sub.cidr,
                "gateway_ip": gateway_ip,
                "vlan_id": vlan_id,
            }),
        });
    }

    for (idx, sg) in security_groups.iter().enumerate() {
        let op_tenant = pick_tenant(&sg.tenant_id, default_tenant);
        let target_name = if sg.name.trim().is_empty() {
            sg.id.clone()
        } else {
            sg.name.trim().to_string()
        };
        let rules_json: Vec<serde_json::Value> = sg
            .rules
            .iter()
            .map(|r| {
                json!({
                    "rule_id": r.id,
                    "direction": r.direction,
                    "ethertype": r.ethertype,
                    "protocol": r.protocol,
                    "port_range_min": r.port_range_min,
                    "port_range_max": r.port_range_max,
                    "remote_ip_prefix": r.remote_ip_prefix,
                })
            })
            .collect();

        operations.push(TransactionOperation {
            operation_id: format!("op-sg-{}-{}", idx + 1, sg.id),
            action: "OPERATION_ACTION_CREATE".to_string(),
            kind: "RESOURCE_KIND_PLUGIN".to_string(),
            tenant_id: op_tenant,
            target_name,
            spec: json!({
                "plugin_type": "security_group",
                "security_group_id": sg.id,
                "description": sg.description,
                "rules": rules_json,
            }),
        });
    }

    Ok(TransactionRequest {
        mode: "TRANSACTION_MODE_STAGED".to_string(),
        comment: "migrated from openstack neutron".to_string(),
        operations,
    })
}

fn pick_tenant(candidate: &str, fallback: &str) -> String {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn resolve_vpc_cidr(
    net: &NeutronNetwork,
    subnets: &[&NeutronSubnet],
) -> Result<String, ProviderError> {
    if let Some(explicit) = &net.cidr_block {
        if !explicit.trim().is_empty() {
            return Ok(explicit.trim().to_string());
        }
    }
    let ipv4_cidrs: Vec<(u32, u8)> = subnets
        .iter()
        .filter_map(|s| parse_ipv4_cidr(&s.cidr))
        .collect();
    if ipv4_cidrs.is_empty() {
        return subnets
            .first()
            .map(|s| s.cidr.clone())
            .ok_or_else(|| {
                ProviderError::InvalidOpenStack(format!(
                    "network {} has no subnets or explicit cidr_block",
                    net.id
                ))
            });
    }
    let mut min_ip = u32::MAX;
    let mut max_ip = 0u32;
    let mut min_prefix = 32u8;
    for (net_addr, prefix) in ipv4_cidrs {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let start = net_addr & mask;
        let end = start | !mask;
        min_ip = min_ip.min(start);
        max_ip = max_ip.max(end);
        min_prefix = min_prefix.min(prefix);
    }
    let diff = min_ip ^ max_ip;
    let common_prefix = (diff.leading_zeros() as u8).min(min_prefix);
    let mask = if common_prefix == 0 {
        0
    } else {
        u32::MAX << (32 - common_prefix)
    };
    let supernet = Ipv4Addr::from(min_ip & mask);
    Ok(format!("{supernet}/{common_prefix}"))
}

fn parse_ipv4_cidr(cidr: &str) -> Option<(u32, u8)> {
    let (ip_str, prefix_str) = cidr.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    Some((u32::from(ip), prefix))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CinderVolume {
    pub id: String,
    pub name: String,
    pub size_gib: u64,
    pub backend_protocol: String,
    pub rbd_cluster_fsid: Option<String>,
    pub rbd_pool: Option<String>,
    pub rbd_image: Option<String>,
    pub nbd_export_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CephClusterConfig {
    pub cluster_fsid: String,
    pub target_pool: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum VolumeTransferStrategy {
    ZeroCopyRbdClone {
        cluster_fsid: String,
        source_pool: String,
        source_image: String,
        target_pool: String,
        snapshot_name: String,
    },
    NbdStream {
        export_uri: String,
        size_bytes: u64,
    },
}

pub fn detect_cinder_transfer_strategy(
    volume: &CinderVolume,
    target_ceph: Option<&CephClusterConfig>,
) -> Result<VolumeTransferStrategy, ProviderError> {
    let is_rbd = volume.backend_protocol.eq_ignore_ascii_case("rbd")
        || volume.backend_protocol.eq_ignore_ascii_case("ceph");

    if is_rbd {
        if let (Some(target), Some(src_fsid), Some(src_pool), Some(src_image)) = (
            target_ceph,
            volume.rbd_cluster_fsid.as_deref(),
            volume.rbd_pool.as_deref(),
            volume.rbd_image.as_deref(),
        ) {
            if src_fsid.eq_ignore_ascii_case(&target.cluster_fsid)
                && !src_pool.is_empty()
                && !src_image.is_empty()
            {
                return Ok(VolumeTransferStrategy::ZeroCopyRbdClone {
                    cluster_fsid: target.cluster_fsid.clone(),
                    source_pool: src_pool.to_string(),
                    source_image: src_image.to_string(),
                    target_pool: target.target_pool.clone(),
                    snapshot_name: format!("ark-migrate-{}", volume.id),
                });
            }
        }
    }

    let export_uri = volume
        .nbd_export_uri
        .clone()
        .filter(|u| !u.trim().is_empty())
        .ok_or_else(|| {
            ProviderError::InvalidOpenStack(format!(
                "cinder volume {} requires nbd_export_uri when shared Ceph RBD clone is unavailable",
                volume.id
            ))
        })?;

    Ok(VolumeTransferStrategy::NbdStream {
        export_uri,
        size_bytes: volume.size_gib.saturating_mul(1024 * 1024 * 1024),
    })
}
