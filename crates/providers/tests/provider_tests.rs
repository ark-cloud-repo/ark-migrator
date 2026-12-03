use std::path::PathBuf;

use providers::openstack::{
    detect_cinder_transfer_strategy, translate_neutron_to_ark, CephClusterConfig, CinderVolume,
    NeutronNetwork, NeutronSecurityGroup, NeutronSecurityGroupRule, NeutronSubnet,
    VolumeTransferStrategy,
};
use providers::proxmox::{parse_proxmox_vm_config, plan_drive_mirror};
use providers::vmware::{
    build_nbdkit_vddk_args, parse_cbt_changed_areas, VcenterDisk, VcenterInventory, VcenterNic,
    VcenterVm, VddkNbdConfig,
};

#[test]
fn vmware_inventory_cbt_and_nbdkit_args() {
    let inv = VcenterInventory {
        vcenter_host: "vc01.internal".to_string(),
        datacenter: "dc1".to_string(),
        vms: vec![VcenterVm {
            moref: "vm-42".to_string(),
            name: "app-01".to_string(),
            guest_os_id: "ubuntu64Guest".to_string(),
            cpu_count: 4,
            memory_mib: 8192,
            snapshot_moref: Some("snapshot-99".to_string()),
            disks: vec![VcenterDisk {
                key: 2000,
                label: "Hard disk 1".to_string(),
                vmdk_path: "[datastore1] app-01/app-01.vmdk".to_string(),
                capacity_bytes: 64 * 1024 * 1024 * 1024,
                thin_provisioned: true,
                change_id: Some("52 3c 71/1".to_string()),
            }],
            nics: vec![VcenterNic {
                label: "Network adapter 1".to_string(),
                mac_address: "00:50:56:ab:cd:ef".to_string(),
                portgroup: "pg-prod".to_string(),
                vlan_id: Some(120),
                static_ips: vec!["10.10.120.15".to_string()],
            }],
        }],
    };
    assert_eq!(inv.find_vm_by_moref("vm-42").unwrap().name, "app-01");
    assert_eq!(inv.find_vm_by_name("app-01").unwrap().moref, "vm-42");

    let cbt_json = r#"{"changedArea":[{"start":1048576,"length":65536},{"start":0,"length":4096}]}"#;
    let extents = parse_cbt_changed_areas(cbt_json).unwrap();
    assert_eq!(extents.len(), 2);
    assert_eq!(extents[0].offset, 0);
    assert_eq!(extents[1].offset, 1048576);
    assert!(extents.iter().all(|e| e.dirty));

    let args = build_nbdkit_vddk_args(&VddkNbdConfig {
        server: "vc01.internal".to_string(),
        port: 443,
        username: "svc-ark".to_string(),
        password_secret: "+/run/secrets/vddk-pass".to_string(),
        thumbprint: "AA:BB:CC".to_string(),
        libdir: PathBuf::from("/opt/vmware-vix-disklib"),
        vm_moref: "vm-42".to_string(),
        snapshot_moref: "snapshot-99".to_string(),
        vmdk_path: "[datastore1] app-01/app-01.vmdk".to_string(),
        socket_path: PathBuf::from("/var/run/nbd-vm42.sock"),
        read_only: true,
    })
    .unwrap();
    assert!(args.contains(&"--readonly".to_string()));
    assert!(args.contains(&"vddk".to_string()));
    assert!(args.contains(&"thumbprint=AA:BB:CC".to_string()));
    assert!(args.contains(&"snapshot=snapshot-99".to_string()));
}

#[test]
fn openstack_neutron_to_ark_transaction_uses_snake_case_specs() {
    let networks = vec![NeutronNetwork {
        id: "net-1".to_string(),
        name: "prod-vpc".to_string(),
        tenant_id: "tenant-alpha".to_string(),
        description: "production vpc".to_string(),
        admin_state_up: true,
        shared: false,
        external: false,
        provider_segmentation_id: Some(210),
        provider_network_type: Some("vlan".to_string()),
        cidr_block: None,
    }];
    let subnets = vec![
        NeutronSubnet {
            id: "sub-1".to_string(),
            name: "app-subnet".to_string(),
            tenant_id: "tenant-alpha".to_string(),
            network_id: "net-1".to_string(),
            cidr: "10.20.1.0/24".to_string(),
            gateway_ip: Some("10.20.1.1".to_string()),
            ip_version: 4,
            enable_dhcp: true,
        },
        NeutronSubnet {
            id: "sub-2".to_string(),
            name: "db-subnet".to_string(),
            tenant_id: "tenant-alpha".to_string(),
            network_id: "net-1".to_string(),
            cidr: "10.20.2.0/24".to_string(),
            gateway_ip: Some("10.20.2.1".to_string()),
            ip_version: 4,
            enable_dhcp: true,
        },
    ];
    let sgs = vec![NeutronSecurityGroup {
        id: "sg-1".to_string(),
        name: "web-sg".to_string(),
        tenant_id: "tenant-alpha".to_string(),
        description: "allow https".to_string(),
        rules: vec![NeutronSecurityGroupRule {
            id: "rule-1".to_string(),
            direction: "ingress".to_string(),
            ethertype: "IPv4".to_string(),
            protocol: Some("tcp".to_string()),
            port_range_min: Some(443),
            port_range_max: Some(443),
            remote_ip_prefix: Some("0.0.0.0/0".to_string()),
        }],
    }];

    let tx = translate_neutron_to_ark("tenant-alpha", &networks, &subnets, &sgs).unwrap();
    assert_eq!(tx.mode, "TRANSACTION_MODE_STAGED");
    assert_eq!(tx.operations.len(), 4);

    let vpc_op = &tx.operations[0];
    assert_eq!(vpc_op.action, "OPERATION_ACTION_CREATE");
    assert_eq!(vpc_op.kind, "RESOURCE_KIND_VPC");
    assert_eq!(vpc_op.target_name, "prod-vpc");
    assert_eq!(vpc_op.spec["cidr_block"], "10.20.0.0/22");
    assert_eq!(vpc_op.spec["description"], "production vpc");

    let sub_op = &tx.operations[1];
    assert_eq!(sub_op.action, "OPERATION_ACTION_CREATE");
    assert_eq!(sub_op.kind, "RESOURCE_KIND_SUBNET");
    assert_eq!(sub_op.spec["vpc_id"], "prod-vpc");
    assert_eq!(sub_op.spec["cidr_block"], "10.20.1.0/24");
    assert_eq!(sub_op.spec["gateway_ip"], "10.20.1.1");
    assert_eq!(sub_op.spec["vlan_id"], 210);
}

#[test]
fn openstack_cinder_detects_shared_ceph_vs_nbd() {
    let shared_vol = CinderVolume {
        id: "vol-1".to_string(),
        name: "boot-vol".to_string(),
        size_gib: 100,
        backend_protocol: "rbd".to_string(),
        rbd_cluster_fsid: Some("fsid-1111".to_string()),
        rbd_pool: Some("cinder-volumes".to_string()),
        rbd_image: Some("volume-vol-1".to_string()),
        nbd_export_uri: Some("nbd://cinder-gw:10809/vol-1".to_string()),
    };
    let ceph = CephClusterConfig {
        cluster_fsid: "fsid-1111".to_string(),
        target_pool: "ark-vms".to_string(),
    };
    let strategy = detect_cinder_transfer_strategy(&shared_vol, Some(&ceph)).unwrap();
    assert!(matches!(
        strategy,
        VolumeTransferStrategy::ZeroCopyRbdClone { .. }
    ));

    let remote_ceph = CephClusterConfig {
        cluster_fsid: "fsid-9999".to_string(),
        target_pool: "ark-vms".to_string(),
    };
    let fallback = detect_cinder_transfer_strategy(&shared_vol, Some(&remote_ceph)).unwrap();
    assert!(matches!(fallback, VolumeTransferStrategy::NbdStream { .. }));
}

#[test]
fn proxmox_config_parser_and_drive_mirror_planner() {
    let api_json = r#"{
        "data": {
            "name": "pve-db-01",
            "cores": 8,
            "memory": 16384,
            "ostype": "l26",
            "net0": "virtio=BC:24:11:22:33:44,bridge=vmbr0,tag=55",
            "scsi0": "ceph-rbd:vm-105-disk-0,size=120G,iothread=1",
            "virtio0": "local-lvm:vm-105-disk-1,size=500M",
            "ide2": "none,media=cdrom"
        }
    }"#;

    let cfg = parse_proxmox_vm_config(api_json).unwrap();
    assert_eq!(cfg.name.as_deref(), Some("pve-db-01"));
    assert_eq!(cfg.cores, 8);
    assert_eq!(cfg.memory_mib, 16384);
    assert_eq!(cfg.nics.len(), 1);
    assert_eq!(cfg.nics[0].mac_address, "bc:24:11:22:33:44");
    assert_eq!(cfg.nics[0].bridge, "vmbr0");
    assert_eq!(cfg.nics[0].vlan_id, Some(55));
    assert_eq!(cfg.disks.len(), 2);
    assert_eq!(cfg.disks[0].interface, "scsi0");
    assert_eq!(cfg.disks[0].storage, "ceph-rbd");
    assert_eq!(cfg.disks[0].size_bytes, 120 * 1024 * 1024 * 1024);
    assert_eq!(cfg.disks[1].interface, "virtio0");
    assert_eq!(cfg.disks[1].size_bytes, 500 * 1024 * 1024);

    let steps = plan_drive_mirror(105, &cfg, "10.90.0.10", 10809).unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0].target_nbd_uri, "nbd://10.90.0.10:10809/vm-105-scsi0");
    assert_eq!(steps[0].qmp_drive_mirror["execute"], "drive-mirror");
    assert_eq!(steps[0].qmp_drive_mirror["arguments"]["format"], "nbd");
    assert_eq!(
        steps[0].qmp_block_job_complete["execute"],
        "block-job-complete"
    );
}
