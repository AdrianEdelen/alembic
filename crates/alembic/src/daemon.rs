//! Host-installable Alembic daemon (`alembicd`) helpers and server-side VMM executor.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use alembic_control_api::{WorkspaceExecOutcome, WorkspaceExecRequest, WorkspaceExecutor};
use alembic_egress_proxy::{
    AllowedTarget, DnsResolver, EgressPolicy, ProxyConfig, ProxyServer, build_tls_client_config,
    normalize_domain_host,
};
use alembic_gatekeeper::EgressClass;
use alembic_vmm::{BoxConfig, EgressVsockBridge, ResourceLimits, StateMount, run_ephemeral};

use crate::{
    EGRESS_GUEST_LOCAL_PORT, EGRESS_VSOCK_PORT, EgressProxyHandle, RunDirGuard, RuntimeAssets,
    next_egress_cid,
};

static DAEMON_RUN_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverKind {
    Btrfs,
    Dir,
}

fn unescape_mount_field(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let Ok(oct) = std::str::from_utf8(&bytes[i + 1..i + 4])
            && let Ok(val) = u8::from_str_radix(oct, 8)
        {
            out.push(val as char);
            i += 4;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn mount_fstype_for_path(path: &Path, mountinfo: &str) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = left.split_whitespace().collect();
        let Some(mp_raw) = fields.get(4) else {
            continue;
        };
        let Some(fstype) = right.split_whitespace().next() else {
            continue;
        };
        let mp = unescape_mount_field(mp_raw);
        let mp_path = Path::new(&mp);
        if path.starts_with(mp_path) {
            let len = mp.len();
            if best.as_ref().is_none_or(|(best_len, _)| len >= *best_len) {
                best = Some((len, fstype.to_string()));
            }
        }
    }
    best.map(|(_, fs)| fs)
}

fn canonicalize_existing_prefix(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut probe = abs.as_path();
    let mut tail = Vec::new();
    while !probe.exists() {
        if let Some(name) = probe.file_name() {
            tail.push(name.to_os_string());
        }
        match probe.parent() {
            Some(p) if !p.as_os_str().is_empty() => probe = p,
            _ => break,
        }
    }
    let mut base = fs::canonicalize(probe).unwrap_or_else(|_| probe.to_path_buf());
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    Some(base)
}

/// Select storage driver from `auto|btrfs|dir`; `auto` probes `/proc/self/mountinfo` and `btrfs` CLI.
pub fn detect_driver(root: &Path, requested: &str) -> Result<DriverKind, String> {
    match requested {
        "btrfs" => Ok(DriverKind::Btrfs),
        "dir" => Ok(DriverKind::Dir),
        "auto" => {
            let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
            let resolved = canonicalize_existing_prefix(root).unwrap_or_else(|| root.to_path_buf());
            let is_btrfs_fs =
                mount_fstype_for_path(&resolved, &mountinfo).as_deref() == Some("btrfs");
            let has_btrfs_cli = is_btrfs_fs
                && Command::new("btrfs")
                    .arg("--version")
                    .output()
                    .is_ok_and(|o| o.status.success());
            if has_btrfs_cli {
                Ok(DriverKind::Btrfs)
            } else {
                Ok(DriverKind::Dir)
            }
        }
        other => Err(format!(
            "unknown driver {other:?} (expected 'auto', 'btrfs', or 'dir')"
        )),
    }
}

/// Bind a role socket (`0o600` when restricted to owner UID, `0o660` when a distinct
/// group-isolated `--planner-uid` connects and `SO_PEERCRED` enforces the exact UID allowlist).
pub fn bind_role_socket(path: &Path, same_uid_only: bool) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    let mode = if same_uid_only { 0o600 } else { 0o660 };
    fs::set_permissions(path, Permissions::from_mode(mode))?;
    Ok(listener)
}

/// Server-side KVM microVM executor wired with per-run `AF_VSOCK` L7 egress proxy.
pub struct VmmWorkspaceExecutor {
    pub assets: RuntimeAssets,
    pub runtime_dir: PathBuf,
    pub egress_policies: BTreeMap<String, EgressPolicy>,
    pub extra_ca_pem: Option<Vec<u8>>,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_private_ips_for_test: bool,
}

impl VmmWorkspaceExecutor {
    pub fn new(assets: RuntimeAssets, runtime_dir: PathBuf) -> Self {
        Self {
            assets,
            runtime_dir,
            egress_policies: BTreeMap::new(),
            extra_ca_pem: None,
            dns_resolver: None,
            #[cfg(any(test, feature = "test-hooks"))]
            allow_private_ips_for_test: false,
        }
    }

    fn resolve_egress_policy(
        &self,
        req: &WorkspaceExecRequest,
    ) -> Result<Option<EgressPolicy>, String> {
        match &req.workspace.egress {
            EgressClass::None => Ok(None),
            EgressClass::Unrestricted => Err(
                "unrestricted egress is not wired in alembicd runtime (fail closed)".to_string(),
            ),
            EgressClass::Restricted { policy_id } => {
                if self.egress_policies.contains_key(policy_id) && !req.egress_allow.is_empty() {
                    return Err(format!(
                        "cannot override configured egress policy '{policy_id}' with inline egress_allow (fail closed)"
                    ));
                }
                let policy = if !req.egress_allow.is_empty() {
                    let mut allowed_targets = Vec::with_capacity(req.egress_allow.len());
                    for t in &req.egress_allow {
                        let host = normalize_domain_host(&t.host).ok_or_else(|| {
                            format!(
                                "invalid or raw-IP egress_allow host {:?} (fail closed)",
                                t.host
                            )
                        })?;
                        if t.port == 0 {
                            return Err("egress_allow port must be > 0 (fail closed)".to_string());
                        }
                        allowed_targets.push(AllowedTarget {
                            host,
                            port: t.port,
                            allow_connect: t.allow_connect,
                        });
                    }
                    EgressPolicy {
                        policy_id: policy_id.clone(),
                        allowed_targets,
                    }
                } else if let Some(pol) = self.egress_policies.get(policy_id) {
                    pol.clone()
                } else {
                    return Err(format!(
                        "restricted egress policy '{policy_id}' has no allowlisted targets in alembicd (fail closed)"
                    ));
                };
                if policy.allowed_targets.is_empty() {
                    return Err(format!(
                        "restricted egress policy '{policy_id}' has empty allowlist (fail closed)"
                    ));
                }
                Ok(Some(policy))
            }
        }
    }
}

impl WorkspaceExecutor for VmmWorkspaceExecutor {
    fn execute(&self, req: &WorkspaceExecRequest) -> Result<WorkspaceExecOutcome, String> {
        if !req.workspace.secrets.is_empty() {
            return Err(
                "RunWorkspace secret injection is not yet wired in alembicd (fail closed)"
                    .to_string(),
            );
        }

        let egress_pol = self.resolve_egress_policy(req)?;
        if egress_pol.is_some()
            && let Some(ca_pem) = self.extra_ca_pem.as_deref()
        {
            build_tls_client_config(Some(ca_pem))
                .map_err(|e| format!("invalid extra_ca_pem configuration: {e}"))?;
        }

        fs::create_dir_all(&self.runtime_dir)
            .map_err(|e| format!("create runtime root {}: {e}", self.runtime_dir.display()))?;
        let seq = DAEMON_RUN_SEQ.fetch_add(1, Ordering::Relaxed);
        let run_dir = self
            .runtime_dir
            .join(format!("run-{}-{seq}", std::process::id()));
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&run_dir)
            .map_err(|e| format!("create run dir {}: {e}", run_dir.display()))?;
        fs::set_permissions(&run_dir, Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod run dir {}: {e}", run_dir.display()))?;
        let _run_guard = RunDirGuard(run_dir.clone());

        let mut egress_proxy_handle: Option<EgressProxyHandle> = None;
        let mut egress_bridge: Option<EgressVsockBridge> = None;
        if let Some(pol) = egress_pol {
            #[cfg(any(test, feature = "test-hooks"))]
            let mut proxy_cfg = {
                let mut cfg = ProxyConfig::new(pol);
                cfg.allow_private_ips_for_test = self.allow_private_ips_for_test;
                cfg
            };
            #[cfg(not(any(test, feature = "test-hooks")))]
            let mut proxy_cfg = ProxyConfig::new(pol);
            proxy_cfg.extra_ca_pem = self.extra_ca_pem.clone();

            let proxy = Arc::new(match &self.dns_resolver {
                Some(resolver) => ProxyServer::new(proxy_cfg, Arc::clone(resolver)),
                None => ProxyServer::with_system_dns(proxy_cfg),
            });

            let egress_sock = run_dir.join(format!("vsock.sock_{EGRESS_VSOCK_PORT}"));
            let _ = fs::remove_file(&egress_sock);
            let listener = UnixListener::bind(&egress_sock)
                .map_err(|e| format!("bind egress socket {}: {e}", egress_sock.display()))?;
            fs::set_permissions(&egress_sock, Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod egress socket {}: {e}", egress_sock.display()))?;
            egress_proxy_handle = Some(EgressProxyHandle::spawn(listener, proxy));
            egress_bridge = Some(EgressVsockBridge {
                cid: next_egress_cid(),
                host_vsock_port: EGRESS_VSOCK_PORT,
                guest_local_port: EGRESS_GUEST_LOCAL_PORT,
            });
        }

        let mut limits = ResourceLimits::default_for_box(256);
        limits.strict = std::env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1");

        let cfg = BoxConfig {
            kernel: self.assets.kernel.clone(),
            initramfs: self.assets.initramfs.clone(),
            rootfs_dir: req
                .rootfs
                .clone()
                .unwrap_or_else(|| self.assets.workspace_rootfs.clone()),
            state: Some(StateMount {
                host_dir: req.branch_path.clone(),
                read_only: false,
            }),
            secrets_dir: None,
            vsock: None,
            egress_vsock: egress_bridge,
            memory_mib: 256,
            cpus: 1,
            limits: Some(limits),
            runtime_dir: run_dir,
            command_override: req.command.clone(),
            cloud_hypervisor_bin: self.assets.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.assets.virtiofsd_bin.clone(),
        };

        let res = run_ephemeral(&cfg, req.timeout);
        drop(egress_proxy_handle);
        let outcome = res.map_err(|e| e.to_string())?;
        Ok(WorkspaceExecOutcome {
            exit_code: outcome.exit_code,
            output: outcome.serial_log,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_matches_longest_prefix_and_unescapes_spaces() {
        let info = "\
25 1 0:23 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
30 25 0:29 / /var/lib/alembic rw,relatime - btrfs /dev/sdb1 rw\n\
31 25 0:30 / /mnt/my\\040drive rw,relatime - btrfs /dev/sdc1 rw\n";
        assert_eq!(
            mount_fstype_for_path(Path::new("/tmp/foo"), info).as_deref(),
            Some("ext4")
        );
        assert_eq!(
            mount_fstype_for_path(Path::new("/var/lib/alembic/sub"), info).as_deref(),
            Some("btrfs")
        );
        assert_eq!(
            mount_fstype_for_path(Path::new("/mnt/my drive/x"), info).as_deref(),
            Some("btrfs")
        );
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
        };
        assert!(
            exec.execute(&req_restricted)
                .unwrap_err()
                .contains("fail closed")
        );

        let mut req_unres = req_restricted;
        req_unres.workspace.egress = EgressClass::Unrestricted;
        assert!(
            exec.execute(&req_unres)
                .unwrap_err()
                .contains("fail closed")
        );
    }
}
