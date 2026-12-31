//! Host-installable Alembic daemon (`alembicd`) helpers and server-side VMM executor.

#![forbid(unsafe_code)]

mod config;
mod doctor;
mod executor;
mod managers;

pub use config::{
    DaemonConfig, DriverKind, bind_role_socket_with_group, check_loopback_backing_permissions,
    default_transfer_limits, detect_driver, sweep_stale_runtime_dirs,
};
pub use doctor::{DoctorCheck, DoctorReport, DoctorStatus, format_doctor_report, run_doctor};
pub use executor::VmmWorkspaceExecutor;
pub use managers::{DEFAULT_OCI_CACHE_VOLUME, DaemonImageManager, DaemonSecretManager};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    use alembic_control_api::{BackendError, WorkspaceExecRequest, WorkspaceExecutor};
    use alembic_egress_proxy::{AllowedTarget, EgressPolicy};
    use alembic_gatekeeper::EgressClass;

    use crate::{RuntimeAssets, RuntimeAssetsConfig};

    #[test]
    fn mountinfo_matches_longest_prefix_and_unescapes_spaces() {
        let info = "\
25 1 0:23 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
30 25 0:29 / /var/lib/alembic rw,relatime - btrfs /dev/sdb1 rw\n\
31 25 0:30 / /mnt/my\\040drive rw,relatime - btrfs /dev/sdc1 rw\n";
        assert_eq!(
            config::mount_fstype_for_path(Path::new("/tmp/foo"), info).as_deref(),
            Some("ext4")
        );
        assert_eq!(
            config::mount_fstype_for_path(Path::new("/var/lib/alembic/sub"), info).as_deref(),
            Some("btrfs")
        );
        assert_eq!(
            config::mount_fstype_for_path(Path::new("/mnt/my drive/x"), info).as_deref(),
            Some("btrfs")
        );
        assert_eq!(
            config::mount_entry_for_path(Path::new("/var/lib/alembic/sub"), info),
            Some(("btrfs".to_string(), "/dev/sdb1".to_string()))
        );
        // Explicit `--driver btrfs` fails closed on non-btrfs or missing CLI.
        assert!(
            config::detect_driver_with_mountinfo(Path::new("/tmp/foo"), "btrfs", info, true)
                .unwrap_err()
                .contains("refusing to fall back to dir")
        );
        assert!(
            config::detect_driver_with_mountinfo(
                Path::new("/var/lib/alembic"),
                "btrfs",
                info,
                false
            )
            .unwrap_err()
            .contains("btrfs-progs")
        );
        assert_eq!(
            config::detect_driver_with_mountinfo(
                Path::new("/var/lib/alembic"),
                "btrfs",
                info,
                true
            )
            .unwrap(),
            DriverKind::Btrfs
        );
        assert_eq!(
            config::detect_driver_with_mountinfo(Path::new("/tmp/foo"), "auto", info, true)
                .unwrap(),
            DriverKind::Dir
        );

        let df = "Filesystem     1024-blocks    Used Available Capacity Mounted on\n/dev/sda1        100000000 5000000   2097152       5% /var/lib\n";
        assert_eq!(
            doctor::parse_df_posix_avail_bytes(df),
            Some(2 * 1024 * 1024 * 1024)
        );

        let warn = doctor::evaluate_loopback_backing(
            "/dev/loop0",
            Path::new("/var/lib/alembic-state.img"),
            20 * 1024 * 1024 * 1024,
            1024 * 1024 * 1024,
            4 * 1024 * 1024 * 1024,
        );
        assert_eq!(warn.status, DoctorStatus::Warn);
        assert!(warn.detail.contains("SPARSE OVERCOMMIT"));

        let ok = doctor::evaluate_loopback_backing(
            "/dev/loop0",
            Path::new("/var/lib/alembic-state.img"),
            4 * 1024 * 1024 * 1024,
            1024 * 1024 * 1024,
            8 * 1024 * 1024 * 1024,
        );
        assert_eq!(ok.status, DoctorStatus::Ok);
    }

    #[test]
    fn executor_fails_closed_on_missing_egress_and_unrestricted() {
        let exec = VmmWorkspaceExecutor::new(
            RuntimeAssets {
                kernel: PathBuf::from("/unused"),
                initramfs: None,
                notes_svc_rootfs: PathBuf::from("/unused"),
                workspace_rootfs: PathBuf::from("/unused"),
                sqlite_rootfs: PathBuf::from("/unused"),
                oci_fetcher_rootfs: PathBuf::from("/unused"),
                cloud_hypervisor_bin: PathBuf::from("/unused"),
                virtiofsd_bin: PathBuf::from("/unused"),
            },
            std::env::temp_dir().join("alembic-daemon-test-rt"),
        );
        let req_restricted = WorkspaceExecRequest {
            volume: "pub".into(),
            branch_id: "b1".into(),
            branch_path: std::env::temp_dir(),
            workspace: alembic_gatekeeper::WorkspaceReq {
                id: "ws-1".into(),
                integrity: alembic_gatekeeper::Integrity::Untrusted,
                egress: EgressClass::Restricted {
                    policy_id: "missing".into(),
                },
                mounts: vec![],
                secrets: vec![],
            },
            rootfs: None,
            egress_allow: vec![],
            command: vec!["true".into()],
            timeout: std::time::Duration::from_secs(5),
            planner_unbound: false,
            cancel: None,
        };
        assert!(matches!(
            exec.execute(&req_restricted).unwrap_err(),
            BackendError::PolicyDenied(ref m) if m.contains("fail closed")
        ));

        let mut req_unres = req_restricted;
        req_unres.workspace.egress = EgressClass::Unrestricted;
        assert!(matches!(
            exec.execute(&req_unres).unwrap_err(),
            BackendError::PolicyDenied(ref m) if m.contains("fail closed")
        ));

        let mut req_sec = req_unres;
        req_sec.workspace.egress = EgressClass::None;
        req_sec.workspace.secrets = vec!["api-token".into()];
        assert!(matches!(
            exec.execute(&req_sec).unwrap_err(),
            BackendError::PolicyDenied(ref m) if m.contains("no secret_vault configured")
        ));
    }

    #[test]
    fn daemon_config_load_validates_policies_rootfs_quota_and_secret_pairing() {
        let dir = std::env::temp_dir().join(format!("alembic-cfg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("alembicd.json");

        let valid = r#"{
            "egress_policies": [
                {
                    "policy_id": "docs-api",
                    "allowed_targets": [
                        { "host": "api.example.com", "port": 443, "allow_connect": true }
                    ]
                }
            ],
            "allowed_rootfs": {
                "alpine": "/opt/alembic/oci-alpine"
            },
            "secrets_vault": "/var/lib/alembic/vault.json",
            "secrets_key_file": "/run/alembic/vault.key",
            "secrets_ram_root": "/dev/shm",
            "planner_uid": 1001,
            "branch_quota_bytes": 1048576,
            "cgroup_strict": true,
            "box_memory_mib": 384,
            "agent_memory_mib": 768,
            "box_cpus": 2,
            "box_pids_max": 256
        }"#;
        fs::write(&cfg_path, valid).unwrap();
        let parsed = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(parsed.egress_policies.len(), 1);
        assert_eq!(parsed.allowed_rootfs.len(), 1);
        assert_eq!(parsed.planner_uid, Some(1001));
        assert_eq!(parsed.branch_quota_bytes, Some(1048576));
        assert_eq!(parsed.cgroup_strict, Some(true));
        assert_eq!(parsed.box_memory_mib, Some(384));
        assert_eq!(parsed.agent_memory_mib, Some(768));
        assert_eq!(parsed.box_cpus, Some(2));
        assert_eq!(parsed.box_pids_max, Some(256));

        let bad_cases = [
            r#"{ "unknown_field": true }"#,
            r#"{ "secrets_vault": "/tmp/v.json" }"#,
            r#"{ "branch_quota_bytes": 0 }"#,
            r#"{ "max_import_bytes": 0 }"#,
            r#"{ "max_import_entries": 0 }"#,
            r#"{ "box_memory_mib": 0 }"#,
            r#"{ "agent_memory_mib": 0 }"#,
            r#"{ "box_cpus": 0 }"#,
            r#"{ "box_pids_max": 0 }"#,
            r#"{ "egress_policies": [ { "policy_id": "p1", "allowed_targets": [] } ] }"#,
            r#"{ "egress_policies": [ { "policy_id": "p1", "allowed_targets": [ { "host": "127.0.0.1", "port": 80 } ] } ] }"#,
            r#"{ "egress_policies": [ { "policy_id": "p1", "allowed_targets": [ { "host": "a.example", "port": 0 } ] } ] }"#,
            r#"{ "egress_policies": [ { "policy_id": "dup", "allowed_targets": [ { "host": "a.example", "port": 443 } ] }, { "policy_id": "dup", "allowed_targets": [ { "host": "b.example", "port": 443 } ] } ] }"#,
            r#"{ "allowed_rootfs": { "../bad": "/opt/x" } }"#,
            r#"{ "egress_policies": [ { "policy_id": "auth", "allowed_targets": [ { "host": "api.example", "port": 443, "allow_connect": true, "auth_header": { "header_name": "Authorization", "value_prefix": "Bearer ", "secret_id": "tok" } } ] } ] }"#,
            r#"{ "egress_policies": [ { "policy_id": "auth", "allowed_targets": [ { "host": "api.example", "port": 443, "auth_header": { "header_name": "Bad\r\nHeader", "secret_id": "tok" } } ] } ] }"#,
            r#"{ "egress_policies": [ { "policy_id": "auth", "allowed_targets": [ { "host": "api.example", "port": 443, "auth_header": { "header_name": "Authorization", "secret_id": "../evil" } } ] } ] }"#,
        ];
        for body in bad_cases {
            fs::write(&cfg_path, body).unwrap();
            assert!(
                DaemonConfig::load(&cfg_path).is_err(),
                "expected config rejection for: {body}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_rootfs_enforces_registry_when_populated() {
        let mut exec = VmmWorkspaceExecutor::new(
            RuntimeAssets {
                kernel: PathBuf::from("/unused"),
                initramfs: None,
                notes_svc_rootfs: PathBuf::from("/unused"),
                workspace_rootfs: PathBuf::from("/opt/default-ws"),
                sqlite_rootfs: PathBuf::from("/unused"),
                oci_fetcher_rootfs: PathBuf::from("/unused"),
                cloud_hypervisor_bin: PathBuf::from("/unused"),
                virtiofsd_bin: PathBuf::from("/unused"),
            },
            std::env::temp_dir().join("alembic-daemon-test-rootfs"),
        );
        assert_eq!(
            exec.resolve_rootfs(None).unwrap(),
            PathBuf::from("/opt/default-ws")
        );
        // Empty allowed_rootfs now fails closed on arbitrary host paths.
        assert!(matches!(
            exec.resolve_rootfs(Some("/tmp/custom")).unwrap_err(),
            BackendError::PolicyDenied(ref m) if m.contains("alias")
        ));

        exec.allowed_rootfs
            .insert("alpine".into(), PathBuf::from("/opt/oci-alpine"));
        assert_eq!(
            exec.resolve_rootfs(Some("alpine")).unwrap(),
            PathBuf::from("/opt/oci-alpine")
        );
        // Even raw paths matching registered entries or default rootfs must fail closed.
        assert!(matches!(
            exec.resolve_rootfs(Some("/opt/oci-alpine")).unwrap_err(),
            BackendError::PolicyDenied(ref m) if m.contains("alias")
        ));
        assert!(matches!(
            exec.resolve_rootfs(Some("/opt/default-ws")).unwrap_err(),
            BackendError::PolicyDenied(ref m) if m.contains("alias")
        ));
        assert!(matches!(
            exec.resolve_rootfs(Some("unknown")).unwrap_err(),
            BackendError::PolicyDenied(ref m) if m.contains("fail closed")
        ));
    }

    #[test]
    fn runtime_assets_resolve_prefers_config_over_defaults_and_doctor_serializes() {
        let cfg = RuntimeAssetsConfig {
            kernel: Some(PathBuf::from("/custom/bzImage")),
            cloud_hypervisor_bin: Some(PathBuf::from("/custom/ch")),
            ..RuntimeAssetsConfig::default()
        };
        let resolved = RuntimeAssets::resolve(Some(&cfg));
        assert_eq!(resolved.kernel, PathBuf::from("/custom/bzImage"));
        assert_eq!(resolved.cloud_hypervisor_bin, PathBuf::from("/custom/ch"));

        let report = DoctorReport {
            ok: false,
            checks: vec![
                DoctorCheck {
                    name: "kvm".into(),
                    status: DoctorStatus::Ok,
                    detail: "ok".into(),
                },
                DoctorCheck {
                    name: "virtiofsd".into(),
                    status: DoctorStatus::Fail,
                    detail: "missing".into(),
                },
            ],
        };
        let formatted = format_doctor_report(&report);
        assert!(formatted.contains("[OK  ] kvm"));
        assert!(formatted.contains("[FAIL] virtiofsd"));
        assert!(formatted.contains("doctor: FAILED"));
        let json = serde_json::to_string(&report).unwrap();
        let parsed: DoctorReport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, report);
    }

    #[test]
    fn executor_fails_closed_when_auth_header_secret_vault_missing() {
        use alembic_egress_proxy::AuthHeaderSpec;
        let mut exec = VmmWorkspaceExecutor::new(
            RuntimeAssets {
                kernel: PathBuf::from("/unused"),
                initramfs: None,
                notes_svc_rootfs: PathBuf::from("/unused"),
                workspace_rootfs: PathBuf::from("/unused"),
                sqlite_rootfs: PathBuf::from("/unused"),
                oci_fetcher_rootfs: PathBuf::from("/unused"),
                cloud_hypervisor_bin: PathBuf::from("/unused"),
                virtiofsd_bin: PathBuf::from("/unused"),
            },
            std::env::temp_dir().join("alembic-daemon-test-auth-hdr"),
        );
        exec.egress_policies.insert(
            "llm".into(),
            EgressPolicy {
                policy_id: "llm".into(),
                allowed_targets: vec![AllowedTarget {
                    host: "api.llm.example".into(),
                    port: 443,
                    allow_connect: false,
                    force_tls: true,
                    auth_header: Some(AuthHeaderSpec {
                        header_name: "Authorization".into(),
                        value_prefix: "Bearer ".into(),
                        secret_id: "llm-key".into(),
                    }),
                }],
            },
        );
        let req = WorkspaceExecRequest {
            volume: "pub".into(),
            branch_id: "b1".into(),
            branch_path: std::env::temp_dir(),
            workspace: alembic_gatekeeper::WorkspaceReq {
                id: "ws-llm".into(),
                integrity: alembic_gatekeeper::Integrity::Untrusted,
                egress: EgressClass::Restricted {
                    policy_id: "llm".into(),
                },
                mounts: vec![],
                secrets: vec![],
            },
            rootfs: None,
            egress_allow: vec![],
            command: vec!["true".into()],
            timeout: std::time::Duration::from_secs(5),
            planner_unbound: false,
            cancel: None,
        };
        assert!(matches!(
            exec.execute(&req).unwrap_err(),
            BackendError::PolicyDenied(ref m) if m.contains("no secret_vault configured")
        ));
    }

    #[test]
    fn sweep_stale_runtime_dirs_removes_socket_dirs_across_prefixes() {
        let root = std::env::temp_dir().join(format!("alembic-sweep-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        for name in ["run-1", "agent-2", "oci-fetcher-3", "keep-dir"] {
            let d = root.join(name);
            fs::create_dir_all(&d).unwrap();
            let sock = d.join("rootfs.sock");
            let _ = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        }
        let removed = sweep_stale_runtime_dirs(&root, &["run-", "agent-", "oci-fetcher-"]);
        assert_eq!(removed, 3);
        assert!(!root.join("run-1").exists());
        assert!(!root.join("agent-2").exists());
        assert!(!root.join("oci-fetcher-3").exists());
        assert!(root.join("keep-dir").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn shipped_example_daemon_config_validates_against_schema() {
        let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/systemd/alembicd.json.example");
        let cfg = DaemonConfig::load(&example_path)
            .expect("packaging/systemd/alembicd.json.example must match DaemonConfig schema");
        assert_eq!(cfg.operator_group.as_deref(), Some("alembic"));
        assert_eq!(cfg.planner_group.as_deref(), Some("alembic-planner"));
        assert_eq!(cfg.box_memory_mib, Some(256));
        assert_eq!(cfg.agent_memory_mib, Some(512));
        assert_eq!(cfg.box_cpus, Some(1));
        assert_eq!(cfg.box_pids_max, Some(128));
        assert_eq!(cfg.egress_io_timeout_secs, Some(120));
    }
}
