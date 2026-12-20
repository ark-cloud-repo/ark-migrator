use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use migrator_core::DiskExtent;
use nbd_streamer::{
    verify_target_sha256, BlockSource, ChunkedStreamer, FileBlockBackend, StreamConfig,
    DEFAULT_CHUNK_SIZE, DEFAULT_MAX_IN_FLIGHT,
};
use providers::openstack::{translate_neutron_to_ark, NeutronBundle};
use providers::proxmox::{parse_proxmox_vm_config, plan_drive_mirror};
use providers::vmware::{
    build_nbdkit_vddk_args, parse_cbt_changed_areas, VcenterInventory, VddkNbdConfig,
};
use serde_json::json;
use virt_v2v_injector::{build_command_args, GuestOsFamily, VirtV2VPlan};

#[derive(Debug, Parser)]
#[command(name = "ark-migrator", version, about = "Ark Cloud OS migration CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProviderArg {
    Vmware,
    Proxmox,
    Openstack,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum GuestOsArg {
    Linux,
    Windows,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Plan {
        #[arg(long, value_enum)]
        provider: ProviderArg,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        vm: Option<String>,
        #[arg(long, default_value = "127.0.0.1")]
        nbd_target_host: String,
        #[arg(long, default_value_t = 10809)]
        nbd_port_base: u16,
        #[arg(long, value_enum, default_value = "linux")]
        guest_os: GuestOsArg,
        #[arg(long)]
        virtio_win_iso: Option<PathBuf>,
    },
    TranslateOpenstack {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        tenant_id: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    StreamDisk {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        target: PathBuf,
        #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE)]
        chunk_size: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_IN_FLIGHT)]
        max_in_flight: usize,
        #[arg(long, default_value_t = false)]
        no_skip_zero: bool,
        #[arg(long)]
        verify_sha256: Option<String>,
        #[arg(long)]
        extents: Option<PathBuf>,
    },
    Serve {
        #[arg(long, default_value = "0.0.0.0:8090")]
        listen: SocketAddr,
        #[arg(long, default_value = "./checkpoints")]
        checkpoint_dir: PathBuf,
        #[arg(long, default_value = "/var/lib/ark-migrator/scratch")]
        scratch_dir: PathBuf,
        #[arg(long, env = "ARK_ALLOW_PRIVATE_LAN", default_value_t = false)]
        allow_private_lan: bool,
        #[arg(long, env = "ARK_ALLOWED_CIDRS")]
        allowed_cidrs: Option<String>,
        #[arg(long, env = "ARK_CDI_UPLOAD_ALLOWED_HOSTS")]
        cdi_upload_allowed_hosts: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_unauthenticated: bool,
    },
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Plan {
            provider,
            input,
            vm,
            nbd_target_host,
            nbd_port_base,
            guest_os,
            virtio_win_iso,
        } => {
            let raw = fs::read_to_string(&input).map_err(|e| e.to_string())?;
            let guest_family = match guest_os {
                GuestOsArg::Linux => GuestOsFamily::Linux,
                GuestOsArg::Windows => GuestOsFamily::Windows,
            };
            let output = match provider {
                ProviderArg::Vmware => {
                    let inv: VcenterInventory =
                        serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                    let selected = match &vm {
                        Some(id) => inv
                            .find_vm_by_moref(id)
                            .or_else(|| inv.find_vm_by_name(id))
                            .ok_or_else(|| format!("vm {id} not found in vcenter inventory"))?,
                        None => inv
                            .vms
                            .first()
                            .ok_or_else(|| "vcenter inventory has no VMs".to_string())?,
                    };
                    let disk = selected
                        .disks
                        .first()
                        .ok_or_else(|| format!("vm {} has no disks", selected.name))?;
                    let nbdkit_args = build_nbdkit_vddk_args(&VddkNbdConfig {
                        server: inv.vcenter_host.clone(),
                        port: 443,
                        username: "svc-ark".to_string(),
                        password_secret: "+/run/secrets/vddk-password".to_string(),
                        thumbprint: "00:00:00:00".to_string(),
                        libdir: PathBuf::from("/opt/vmware-vix-disklib"),
                        vm_moref: selected.moref.clone(),
                        snapshot_moref: selected
                            .snapshot_moref
                            .clone()
                            .unwrap_or_else(|| "snapshot-latest".to_string()),
                        vmdk_path: disk.vmdk_path.clone(),
                        socket_path: PathBuf::from(format!("/var/run/nbd-{}.sock", selected.moref)),
                        read_only: true,
                    })
                    .map_err(|e| e.to_string())?;
                    let v2v = build_command_args(&VirtV2VPlan {
                        disk_path: PathBuf::from(format!("/var/lib/ark-migrator/scratch/{}.raw", selected.name)),
                        guest_os: guest_family,
                        virtio_win_iso,
                        network_bridge: Some("br-ark".to_string()),
                        output_dir: None,
                        root_device: None,
                        in_place: true,
                        verbose: false,
                        mac_bridges: selected
                            .nics
                            .iter()
                            .map(|n| (n.mac_address.clone(), "br-ark".to_string()))
                            .collect(),
                    })
                    .map_err(|e| e.to_string())?;
                    json!({
                        "provider": "vmware",
                        "vm": selected,
                        "nbdkit_args": nbdkit_args,
                        "virt_v2v": v2v,
                    })
                }
                ProviderArg::Proxmox => {
                    let cfg = parse_proxmox_vm_config(&raw).map_err(|e| e.to_string())?;
                    let vm_id: u32 = vm
                        .as_deref()
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(100);
                    let steps = plan_drive_mirror(vm_id, &cfg, &nbd_target_host, nbd_port_base)
                        .map_err(|e| e.to_string())?;
                    let v2v = build_command_args(&VirtV2VPlan {
                        disk_path: PathBuf::from(format!("/var/lib/ark-migrator/scratch/vm-{vm_id}.raw")),
                        guest_os: guest_family,
                        virtio_win_iso,
                        network_bridge: Some("br-ark".to_string()),
                        output_dir: None,
                        root_device: None,
                        in_place: true,
                        verbose: false,
                        mac_bridges: cfg
                            .nics
                            .iter()
                            .map(|n| (n.mac_address.clone(), "br-ark".to_string()))
                            .collect(),
                    })
                    .map_err(|e| e.to_string())?;
                    json!({
                        "provider": "proxmox",
                        "vm_id": vm_id,
                        "config": cfg,
                        "drive_mirror_steps": steps,
                        "virt_v2v": v2v,
                    })
                }
                ProviderArg::Openstack => {
                    let bundle: NeutronBundle =
                        serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                    let tx = translate_neutron_to_ark(
                        &bundle.tenant_id,
                        &bundle.networks,
                        &bundle.subnets,
                        &bundle.security_groups,
                    )
                    .map_err(|e| e.to_string())?;
                    json!({
                        "provider": "openstack",
                        "transaction_request": tx,
                    })
                }
            };
            let printed = serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?;
            println!("{printed}");
        }
        Commands::TranslateOpenstack {
            input,
            tenant_id,
            output,
        } => {
            let raw = fs::read_to_string(&input).map_err(|e| e.to_string())?;
            let bundle: NeutronBundle = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let effective_tenant = tenant_id.as_deref().unwrap_or(&bundle.tenant_id);
            let tx = translate_neutron_to_ark(
                effective_tenant,
                &bundle.networks,
                &bundle.subnets,
                &bundle.security_groups,
            )
            .map_err(|e| e.to_string())?;
            let serialized = serde_json::to_string_pretty(&tx).map_err(|e| e.to_string())?;
            if let Some(out_path) = output {
                fs::write(out_path, &serialized).map_err(|e| e.to_string())?;
            } else {
                println!("{serialized}");
            }
        }
        Commands::StreamDisk {
            source,
            target,
            chunk_size,
            max_in_flight,
            no_skip_zero,
            verify_sha256,
            extents,
        } => {
            let src = Arc::new(
                FileBlockBackend::open_read_only(&source)
                    .await
                    .map_err(|e| e.to_string())?,
            );
            let src_size = src.size_bytes().await.map_err(|e| e.to_string())?;
            let dst = Arc::new(
                FileBlockBackend::open_read_write(&target, true, Some(src_size))
                    .await
                    .map_err(|e| e.to_string())?,
            );
            let streamer = ChunkedStreamer::new(StreamConfig {
                chunk_size,
                max_in_flight,
                skip_zero_chunks: !no_skip_zero,
                verify_sha256: verify_sha256.clone(),
            })
            .map_err(|e| e.to_string())?;

            let stats = if let Some(ext_path) = extents {
                let raw_ext = fs::read_to_string(&ext_path).map_err(|e| e.to_string())?;
                let parsed: Vec<DiskExtent> = match serde_json::from_str(&raw_ext) {
                    Ok(v) => v,
                    Err(_) => parse_cbt_changed_areas(&raw_ext).map_err(|e| e.to_string())?,
                };
                streamer
                    .stream_extents(src, Arc::clone(&dst), &parsed)
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                let s = streamer
                    .stream_full(src, Arc::clone(&dst))
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(expected) = &verify_sha256 {
                    verify_target_sha256(dst.as_ref(), expected, chunk_size)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                s
            };
            let printed = serde_json::to_string_pretty(&stats).map_err(|e| e.to_string())?;
            println!("{printed}");
        }
        Commands::Serve {
            listen,
            checkpoint_dir,
            scratch_dir,
            allow_private_lan,
            allowed_cidrs,
            cdi_upload_allowed_hosts,
            allow_unauthenticated,
        } => {
            let cidrs = parse_cidrs_csv(allowed_cidrs.as_deref())?;
            let node_ips = parse_ips_csv(std::env::var("ARK_CLUSTER_NODE_IPS").ok().as_deref())?;
            let cdi_hosts = cdi_upload_allowed_hosts
                .as_deref()
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                })
                .filter(|v| !v.is_empty())
                .unwrap_or_else(migrator_cli::server::default_cdi_upload_allowed_hosts);
            let cfg = migrator_cli::server::ServerConfig {
                auth_token: std::env::var("MIGRATOR_AUTH_TOKEN").ok(),
                allow_unauthenticated,
                scratch_dir,
                ssrf_policy: providers::ssrf::SsrfPolicy {
                    server_allow_private_lan: allow_private_lan,
                    allowed_cidrs: cidrs,
                    cluster_node_ips: node_ips,
                },
                cdi_upload_allowed_hosts: cdi_hosts,
                allow_local_file_sources: false,
            };
            migrator_cli::server::serve_with_config(listen, checkpoint_dir, cfg).await?;
        }
    }
    Ok(())
}

fn parse_cidrs_csv(raw: Option<&str>) -> Result<Vec<providers::ssrf::IpCidr>, String> {
    let mut out = Vec::new();
    let Some(csv) = raw else {
        return Ok(out);
    };
    for part in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(part.parse().map_err(|e: providers::ProviderError| e.to_string())?);
    }
    Ok(out)
}

fn parse_ips_csv(raw: Option<&str>) -> Result<Vec<std::net::IpAddr>, String> {
    let mut out = Vec::new();
    let Some(csv) = raw else {
        return Ok(out);
    };
    for part in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(
            part.parse()
                .map_err(|_| format!("invalid ip in ARK_CLUSTER_NODE_IPS: {part}"))?,
        );
    }
    Ok(out)
}
