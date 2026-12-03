use std::path::PathBuf;

use virt_v2v_injector::{
    build_command_args, GuestOsFamily, IdentityPreserver, InjectorError, NicIdentity, VirtV2VPlan,
    VmIdentity,
};

#[test]
fn builds_linux_and_windows_virt_v2v_commands() {
    let linux_plan = VirtV2VPlan {
        disk_path: PathBuf::from("/var/lib/ark/scratch/vm1.raw"),
        guest_os: GuestOsFamily::Linux,
        virtio_win_iso: None,
        network_bridge: Some("br-ark".to_string()),
        output_dir: None,
        root_device: Some("/dev/sda1".to_string()),
        in_place: true,
        verbose: true,
        mac_bridges: vec![("00-50-56-AA-BB-CC".to_string(), "br-ark".to_string())],
    };
    let linux_cmd = build_command_args(&linux_plan).unwrap();
    assert_eq!(linux_cmd.program, "virt-v2v-in-place");
    assert!(linux_cmd.env.is_empty());
    assert!(linux_cmd
        .args
        .contains(&"00:50:56:aa:bb:cc:bridge:br-ark".to_string()));

    let win_missing = VirtV2VPlan {
        disk_path: PathBuf::from("/var/lib/ark/scratch/win.raw"),
        guest_os: GuestOsFamily::Windows,
        virtio_win_iso: None,
        network_bridge: None,
        output_dir: None,
        root_device: None,
        in_place: true,
        verbose: false,
        mac_bridges: vec![],
    };
    assert!(matches!(
        build_command_args(&win_missing).unwrap_err(),
        InjectorError::MissingVirtioWinIso
    ));

    let win_ok = VirtV2VPlan {
        virtio_win_iso: Some(PathBuf::from("/usr/share/virtio-win/virtio-win.iso")),
        ..win_missing
    };
    let win_cmd = build_command_args(&win_ok).unwrap();
    assert_eq!(
        win_cmd.env,
        vec![(
            "VIRTIO_WIN".to_string(),
            "/usr/share/virtio-win/virtio-win.iso".to_string()
        )]
    );
}

#[test]
fn identity_preserver_validates_mac_vlan_and_static_ips() {
    let source = VmIdentity {
        vm_id: "vm-1".to_string(),
        nics: vec![NicIdentity {
            mac_address: "00:50:56:AB:CD:EF".to_string(),
            static_ips: vec!["10.20.1.10/24".to_string(), "10.20.1.11/24".to_string()],
            vlan_id: Some(210),
        }],
    };
    let matching_target = VmIdentity {
        vm_id: "ark-vm-1".to_string(),
        nics: vec![NicIdentity {
            mac_address: "00-50-56-ab-cd-ef".to_string(),
            static_ips: vec!["10.20.1.11/24".to_string(), "10.20.1.10/24".to_string()],
            vlan_id: Some(210),
        }],
    };
    IdentityPreserver::validate(&source, &matching_target).unwrap();

    let wrong_ip_target = VmIdentity {
        vm_id: "ark-vm-1".to_string(),
        nics: vec![NicIdentity {
            mac_address: "00:50:56:ab:cd:ef".to_string(),
            static_ips: vec!["10.20.1.99/24".to_string()],
            vlan_id: Some(210),
        }],
    };
    assert!(matches!(
        IdentityPreserver::validate(&source, &wrong_ip_target).unwrap_err(),
        InjectorError::StaticIpMismatch { .. }
    ));

    let wrong_mac_target = VmIdentity {
        vm_id: "ark-vm-1".to_string(),
        nics: vec![NicIdentity {
            mac_address: "00:50:56:00:00:01".to_string(),
            static_ips: vec!["10.20.1.10/24".to_string(), "10.20.1.11/24".to_string()],
            vlan_id: Some(210),
        }],
    };
    assert!(matches!(
        IdentityPreserver::validate(&source, &wrong_mac_target).unwrap_err(),
        InjectorError::MacAddressMismatch { .. }
    ));
}
