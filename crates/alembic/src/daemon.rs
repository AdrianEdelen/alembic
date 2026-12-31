//! Host-installable Alembic daemon (`alembicd`) helpers and server-side VMM executor.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use alembic_control_api::{
    AgentIoEvent, AgentSessionExecutor, AgentSessionOutcome, AgentSessionRequest, BackendError,
    ImageManager, PulledImageInfo, SecretManager, SecretSummary, SpawnPlannerListenerFn,
    WorkspaceExecOutcome, WorkspaceExecRequest, WorkspaceExecutor,
};
use alembic_egress_proxy::{
    AllowedTarget, DnsResolver, EgressPolicy, EgressProxyHandle, ProxyConfig, ProxyServer,
    ResolvedAuthHeader, SystemDnsResolver, build_tls_client_config, normalize_domain_host,
    validate_injected_header_name, validate_injected_header_value,
};
use alembic_gatekeeper::{
    EgressClass, Integrity, Sensitivity, VolumeMode as GateVolumeMode, validate_id,
};
use alembic_oci_fetcher::{FetcherBoxHost, OciCacheStore, VmmFetcherRunner};
use alembic_secret_broker::{
    InjectedSecretDir, RAM_DIR_PREFIX, SecretVault, is_ram_backed_mount, sweep_stale_ram_dirs,
};
use alembic_vmm::{
    BoxConfig, DEFAULT_BOX_CPUS, DEFAULT_BOX_MEMORY_MIB, DEFAULT_EGRESS_GUEST_LOCAL_PORT,
    DEFAULT_EGRESS_VSOCK_PORT, DEFAULT_PLANNER_VSOCK_PORT, DEFAULT_PTY_VSOCK_PORT,
    EgressVsockBridge, HostVsockBridge, PtySanitizer, ResourceLimits, StateMount, boot_box,
    cgroup::detect_cgroup_parent, create_private_run_dir, next_vsock_cid,
    run_ephemeral_cancellable, stop_box,
};
use serde::{Deserialize, Serialize};
use state_btrfs::{
    BtrfsDriver, CoWDriver, DirCopyDriver, StateManager, TransferLimits, VolumeMode,
};

use crate::{RuntimeAssets, RuntimeAssetsConfig};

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

fn mount_entry_for_path(path: &Path, mountinfo: &str) -> Option<(String, String)> {
    let mut best: Option<(usize, String, String)> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = left.split_whitespace().collect();
        let Some(mp_raw) = fields.get(4) else {
            continue;
        };
        let mut right_fields = right.split_whitespace();
        let Some(fstype) = right_fields.next() else {
            continue;
        };
        let source = right_fields.next().unwrap_or("");
        let mp = unescape_mount_field(mp_raw);
        let mp_path = Path::new(&mp);
        if path.starts_with(mp_path) {
            let len = mp.len();
            if best
                .as_ref()
                .is_none_or(|(best_len, _, _)| len >= *best_len)
            {
                best = Some((len, fstype.to_string(), source.to_string()));
            }
        }
    }
    best.map(|(_, fs, src)| (fs, src))
}

#[cfg(test)]
fn mount_fstype_for_path(path: &Path, mountinfo: &str) -> Option<String> {
    mount_entry_for_path(path, mountinfo).map(|(fs, _)| fs)
}

fn parse_df_posix_avail_bytes(stdout: &str) -> Option<u64> {
    let line = stdout.lines().nth(1)?;
    let avail_kib = line.split_whitespace().nth(3)?.parse::<u64>().ok()?;
    avail_kib.checked_mul(1024)
}

fn evaluate_loopback_backing(
    source_dev: &str,
    backing_path: &Path,
    apparent_bytes: u64,
    allocated_bytes: u64,
    host_avail_bytes: u64,
) -> DoctorCheck {
    let unallocated = apparent_bytes.saturating_sub(allocated_bytes);
    let mib = |b: u64| b / (1024 * 1024);
    let overcommitted = host_avail_bytes < unallocated;
    DoctorCheck {
        name: "loopback_backing".into(),
        status: if overcommitted {
            DoctorStatus::Warn
        } else {
            DoctorStatus::Ok
        },
        detail: if overcommitted {
            format!(
                "{source_dev} -> {} SPARSE OVERCOMMIT: apparent={} MiB, allocated={} MiB, remaining={} MiB > host_free={} MiB",
                backing_path.display(),
                mib(apparent_bytes),
                mib(allocated_bytes),
                mib(unallocated),
                mib(host_avail_bytes),
            )
        } else {
            format!(
                "{source_dev} -> {} (apparent={} MiB, allocated={} MiB, host_free={} MiB)",
                backing_path.display(),
                mib(apparent_bytes),
                mib(allocated_bytes),
                mib(host_avail_bytes),
            )
        },
    }
}

fn loopback_backing_info(root: &Path, mountinfo: &str) -> Option<(String, PathBuf, fs::Metadata)> {
    let resolved = canonicalize_existing_prefix(root).unwrap_or_else(|| root.to_path_buf());
    let (_, source_dev) = mount_entry_for_path(&resolved, mountinfo)?;
    let loop_name = source_dev.strip_prefix("/dev/")?;
    if !loop_name.starts_with("loop") {
        return None;
    }
    let backing_raw = fs::read_to_string(format!("/sys/block/{loop_name}/loop/backing_file"))
        .ok()?
        .trim()
        .to_string();
    if backing_raw.is_empty() {
        return None;
    }
    let backing_path = PathBuf::from(&backing_raw);
    let meta = fs::metadata(&backing_path).ok()?;
    Some((source_dev, backing_path, meta))
}

/// Fail closed at `alembicd` startup if a loopback Btrfs backing file is group/world-accessible.
pub fn check_loopback_backing_permissions(root: &Path) -> Result<(), String> {
    let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
        return Ok(());
    };
    let Some((_, backing_path, meta)) = loopback_backing_info(root, &mountinfo) else {
        return Ok(());
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "loopback backing image {} has insecure mode {mode:04o}; expected 0600 (run chmod 0600)",
            backing_path.display()
        ));
    }
    Ok(())
}

/// Recursively remove stale runtime directories (including Unix domain sockets) matching any
/// prefix under `runtime_root` left behind after a prior `SIGKILL`/power loss.
pub fn sweep_stale_runtime_dirs(runtime_root: &Path, prefixes: &[&str]) -> usize {
    let Ok(entries) = fs::read_dir(runtime_root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !prefixes.iter().any(|p| name_str.starts_with(p)) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() && fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn probe_loopback_backing(root: &Path, mountinfo: &str) -> Option<DoctorCheck> {
    let (source_dev, backing_path, meta) = loopback_backing_info(root, mountinfo)?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Some(DoctorCheck {
            name: "loopback_backing".into(),
            status: DoctorStatus::Fail,
            detail: format!(
                "{source_dev} -> {} has insecure mode {mode:04o} (expected 0600)",
                backing_path.display()
            ),
        });
    }
    let apparent = meta.len();
    let allocated = meta.blocks().saturating_mul(512);
    let parent = backing_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/"));
    let df_out = Command::new("df")
        .args(["-P", "-k"])
        .arg(parent)
        .output()
        .ok()?;
    if !df_out.status.success() {
        return None;
    }
    let host_avail = parse_df_posix_avail_bytes(&String::from_utf8_lossy(&df_out.stdout))?;
    Some(evaluate_loopback_backing(
        &source_dev,
        &backing_path,
        apparent,
        allocated,
        host_avail,
    ))
}

fn detect_driver_with_mountinfo(
    root: &Path,
    requested: &str,
    mountinfo: &str,
    has_btrfs_cli: bool,
) -> Result<DriverKind, String> {
    let resolved = canonicalize_existing_prefix(root).unwrap_or_else(|| root.to_path_buf());
    let fstype = mount_entry_for_path(&resolved, mountinfo).map(|(fs, _)| fs);
    let is_btrfs_fs = fstype.as_deref() == Some("btrfs");
    match requested {
        "btrfs" => {
            if !is_btrfs_fs {
                let actual = fstype.as_deref().unwrap_or("unknown");
                return Err(format!(
                    "--driver btrfs requested, but {} is mounted on '{actual}' (not btrfs); refusing to fall back to dir",
                    root.display()
                ));
            }
            if !has_btrfs_cli {
                return Err(
                    "--driver btrfs requested, but 'btrfs' CLI (btrfs-progs) is unavailable; refusing to start"
                        .into(),
                );
            }
            Ok(DriverKind::Btrfs)
        }
        "dir" => Ok(DriverKind::Dir),
        "auto" => {
            if is_btrfs_fs && has_btrfs_cli {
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

/// Select storage driver from `auto|btrfs|dir`.
/// Explicit `--driver btrfs` fails closed if `root` is not mounted on Btrfs or `btrfs` CLI is missing.
pub fn detect_driver(root: &Path, requested: &str) -> Result<DriverKind, String> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let has_btrfs_cli = Command::new("btrfs")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    detect_driver_with_mountinfo(root, requested, &mountinfo, has_btrfs_cli)
}

/// Bind a role socket restricted initially to `0o600`; when `group_gid` is `Some(gid)`,
/// `chown`s the socket group to `gid` first and only then relaxes permissions to `0o660`
/// (eliminating any world/wrong-group race window).
pub fn bind_role_socket_with_group(
    path: &Path,
    group_gid: Option<u32>,
) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    if let Some(gid) = group_gid {
        std::os::unix::fs::chown(path, None, Some(gid))?;
        fs::set_permissions(path, Permissions::from_mode(0o660))?;
    }
    Ok(listener)
}

/// Declarative JSON host configuration for `alembicd`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    #[serde(default)]
    pub egress_policies: Vec<EgressPolicy>,
    #[serde(default)]
    pub allowed_rootfs: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub secrets_vault: Option<PathBuf>,
    #[serde(default)]
    pub secrets_key_file: Option<PathBuf>,
    #[serde(default)]
    pub secrets_ram_root: Option<PathBuf>,
    #[serde(default)]
    pub extra_ca_cert: Option<PathBuf>,
    #[serde(default)]
    pub operator_group: Option<String>,
    #[serde(default)]
    pub operator_gid: Option<u32>,
    #[serde(default)]
    pub planner_uid: Option<u32>,
    #[serde(default)]
    pub planner_user: Option<String>,
    #[serde(default)]
    pub planner_group: Option<String>,
    #[serde(default)]
    pub planner_gid: Option<u32>,
    #[serde(default)]
    pub branch_quota_bytes: Option<u64>,
    #[serde(default)]
    pub max_import_bytes: Option<u64>,
    #[serde(default)]
    pub max_import_entries: Option<usize>,
    #[serde(default)]
    pub cgroup_strict: Option<bool>,
    #[serde(default)]
    pub egress_io_timeout_secs: Option<u64>,
    #[serde(default)]
    pub assets: RuntimeAssetsConfig,
}

impl DaemonConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw =
            fs::read(path).map_err(|e| format!("read daemon config {}: {e}", path.display()))?;
        let cfg: Self = serde_json::from_slice(&raw)
            .map_err(|e| format!("parse daemon config {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for pol in &self.egress_policies {
            validate_id(&pol.policy_id)
                .map_err(|e| format!("invalid egress policy id {:?}: {e}", pol.policy_id))?;
            if !seen.insert(pol.policy_id.as_str()) {
                return Err(format!("duplicate egress policy id {:?}", pol.policy_id));
            }
            if pol.allowed_targets.is_empty() {
                return Err(format!(
                    "egress policy '{}' must declare at least one allowed target",
                    pol.policy_id
                ));
            }
            for t in &pol.allowed_targets {
                if normalize_domain_host(&t.host).is_none() {
                    return Err(format!(
                        "egress policy '{}' has invalid or raw-IP target host {:?}",
                        pol.policy_id, t.host
                    ));
                }
                if t.port == 0 {
                    return Err(format!(
                        "egress policy '{}' target '{}' port must be > 0",
                        pol.policy_id, t.host
                    ));
                }
                if let Some(ref auth) = t.auth_header {
                    validate_id(&auth.secret_id).map_err(|e| {
                        format!(
                            "egress policy '{}' target '{}' invalid auth_header.secret_id: {e}",
                            pol.policy_id, t.host
                        )
                    })?;
                    validate_injected_header_name(&auth.header_name).map_err(|e| {
                        format!(
                            "egress policy '{}' target '{}' invalid auth_header.header_name: {e}",
                            pol.policy_id, t.host
                        )
                    })?;
                    validate_injected_header_value(&auth.value_prefix).map_err(|e| {
                        format!(
                            "egress policy '{}' target '{}' invalid auth_header.value_prefix: {e}",
                            pol.policy_id, t.host
                        )
                    })?;
                    if t.allow_connect {
                        return Err(format!(
                            "egress policy '{}' target '{}' cannot combine allow_connect with auth_header",
                            pol.policy_id, t.host
                        ));
                    }
                    let consumer_id = format!("egress-{}", pol.policy_id);
                    validate_id(&consumer_id).map_err(|e| {
                        format!(
                            "egress policy '{}' too long for auth_header consumer binding: {e}",
                            pol.policy_id
                        )
                    })?;
                }
            }
        }
        for (key, path) in &self.allowed_rootfs {
            validate_id(key).map_err(|e| format!("invalid allowed_rootfs key {key:?}: {e}"))?;
            if path.as_os_str().is_empty() {
                return Err(format!("allowed_rootfs entry '{key}' has empty path"));
            }
        }
        if self.secrets_vault.is_some() != self.secrets_key_file.is_some() {
            return Err(
                "secrets_vault and secrets_key_file must both be configured together".into(),
            );
        }
        if self.branch_quota_bytes == Some(0) {
            return Err("branch_quota_bytes must be > 0".into());
        }
        if self.max_import_bytes == Some(0) {
            return Err("max_import_bytes must be > 0".into());
        }
        if self.max_import_entries == Some(0) {
            return Err("max_import_entries must be > 0".into());
        }
        if self.egress_io_timeout_secs == Some(0) {
            return Err("egress_io_timeout_secs must be > 0".into());
        }
        Ok(())
    }
}

/// Server-side KVM microVM executor wired with per-run `AF_VSOCK` L7 egress proxy and RAM secrets.
pub struct VmmWorkspaceExecutor {
    pub assets: RuntimeAssets,
    pub runtime_dir: PathBuf,
    pub egress_policies: BTreeMap<String, EgressPolicy>,
    pub allowed_rootfs: BTreeMap<String, PathBuf>,
    pub oci_cache: Option<OciCacheStore>,
    pub secret_vault: Option<(Arc<Mutex<SecretVault>>, PathBuf)>,
    pub extra_ca_pem: Option<Vec<u8>>,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    pub cgroup_strict: bool,
    pub egress_io_timeout: Option<Duration>,
    pub shutdown: Option<&'static AtomicBool>,
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_private_ips_for_test: bool,
}

impl VmmWorkspaceExecutor {
    pub fn new(assets: RuntimeAssets, runtime_dir: PathBuf) -> Self {
        Self {
            assets,
            runtime_dir,
            egress_policies: BTreeMap::new(),
            allowed_rootfs: BTreeMap::new(),
            oci_cache: None,
            secret_vault: None,
            extra_ca_pem: None,
            dns_resolver: None,
            cgroup_strict: false,
            egress_io_timeout: None,
            shutdown: None,
            #[cfg(any(test, feature = "test-hooks"))]
            allow_private_ips_for_test: false,
        }
    }

    fn is_shutdown(&self) -> bool {
        self.shutdown
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }

    pub fn resolve_rootfs(&self, requested: Option<&str>) -> Result<PathBuf, BackendError> {
        let Some(alias) = requested else {
            return Ok(self.assets.workspace_rootfs.clone());
        };
        if let Err(detail) = validate_id(alias) {
            return Err(BackendError::PolicyDenied(format!(
                "requested rootfs {alias:?} must be a registered alias, not a host path: {detail}"
            )));
        }
        if let Some(registered) = self.allowed_rootfs.get(alias) {
            return Ok(registered.clone());
        }
        if let Some(cache) = &self.oci_cache
            && let Ok(Some(img)) = cache.get_image(alias)
        {
            return Ok(img.rootfs_dir);
        }
        Err(BackendError::PolicyDenied(format!(
            "requested rootfs alias {alias:?} is not in daemon allowed_rootfs registry or pulled OCI cache (fail closed)"
        )))
    }

    fn resolve_egress_policy(
        &self,
        req: &WorkspaceExecRequest,
    ) -> Result<Option<EgressPolicy>, BackendError> {
        match &req.workspace.egress {
            EgressClass::None => Ok(None),
            EgressClass::Unrestricted => Err(BackendError::PolicyDenied(
                "unrestricted egress is not wired in alembicd runtime (fail closed)".to_string(),
            )),
            EgressClass::Restricted { policy_id } => {
                if self.egress_policies.contains_key(policy_id) && !req.egress_allow.is_empty() {
                    return Err(BackendError::PolicyDenied(format!(
                        "cannot override configured egress policy '{policy_id}' with inline egress_allow (fail closed)"
                    )));
                }
                let policy = if !req.egress_allow.is_empty() {
                    if req.workspace.integrity == Integrity::Trusted {
                        return Err(BackendError::PolicyDenied(
                            "inline egress_allow is forbidden for Trusted workspaces (declare a policy in alembicd.json)"
                                .to_string(),
                        ));
                    }
                    let mut allowed_targets = Vec::with_capacity(req.egress_allow.len());
                    for t in &req.egress_allow {
                        let host = normalize_domain_host(&t.host).ok_or_else(|| {
                            BackendError::PolicyDenied(format!(
                                "invalid or raw-IP egress_allow host {:?} (fail closed)",
                                t.host
                            ))
                        })?;
                        if t.port == 0 {
                            return Err(BackendError::PolicyDenied(
                                "egress_allow port must be > 0 (fail closed)".to_string(),
                            ));
                        }
                        allowed_targets.push(AllowedTarget {
                            host,
                            port: t.port,
                            allow_connect: t.allow_connect,
                            force_tls: false,
                            auth_header: None,
                        });
                    }
                    EgressPolicy {
                        policy_id: policy_id.clone(),
                        allowed_targets,
                    }
                } else if let Some(pol) = self.egress_policies.get(policy_id) {
                    pol.clone()
                } else {
                    return Err(BackendError::PolicyDenied(format!(
                        "restricted egress policy '{policy_id}' has no allowlisted targets in alembicd (fail closed)"
                    )));
                };
                if policy.allowed_targets.is_empty() {
                    return Err(BackendError::PolicyDenied(format!(
                        "restricted egress policy '{policy_id}' has empty allowlist (fail closed)"
                    )));
                }
                Ok(Some(policy))
            }
        }
    }
}

impl VmmWorkspaceExecutor {
    fn spawn_egress_proxy_for_policy(
        &self,
        pol: EgressPolicy,
        cid: u32,
        run_dir: &Path,
    ) -> Result<(EgressProxyHandle, EgressVsockBridge), BackendError> {
        #[cfg(any(test, feature = "test-hooks"))]
        let mut proxy_cfg = {
            let mut cfg = ProxyConfig::new(pol);
            cfg.allow_private_ips_for_test = self.allow_private_ips_for_test;
            cfg
        };
        #[cfg(not(any(test, feature = "test-hooks")))]
        let mut proxy_cfg = ProxyConfig::new(pol);
        proxy_cfg.extra_ca_pem = self.extra_ca_pem.clone();
        if let Some(timeout) = self.egress_io_timeout {
            proxy_cfg.io_timeout = timeout;
        }
        let consumer_id = format!("egress-{}", proxy_cfg.policy.policy_id);
        for target in &proxy_cfg.policy.allowed_targets {
            let Some(ref auth) = target.auth_header else {
                continue;
            };
            let Some((vault, _)) = &self.secret_vault else {
                return Err(BackendError::PolicyDenied(format!(
                    "egress policy '{}' declares auth_header secret '{}' but alembicd has no secret_vault configured (fail closed)",
                    proxy_cfg.policy.policy_id, auth.secret_id
                )));
            };
            let secret_bytes = {
                let guard = vault.lock().map_err(|_| {
                    BackendError::Internal("secret vault lock poisoned".to_string())
                })?;
                guard
                    .unseal_for_consumer(
                        &auth.secret_id,
                        &consumer_id,
                        std::slice::from_ref(&auth.secret_id),
                    )
                    .map_err(|e| {
                        BackendError::PolicyDenied(format!(
                            "failed unsealing egress auth_header secret '{}': {e}",
                            auth.secret_id
                        ))
                    })?
            };
            let secret_str = std::str::from_utf8(&secret_bytes).map_err(|_| {
                BackendError::PolicyDenied(format!(
                    "egress auth_header secret '{}' is not valid UTF-8",
                    auth.secret_id
                ))
            })?;
            let resolved_hdr = ResolvedAuthHeader::from_prefix_and_secret(
                auth.header_name.clone(),
                &auth.value_prefix,
                secret_str,
            );
            validate_injected_header_name(&resolved_hdr.header_name)
                .map_err(BackendError::PolicyDenied)?;
            validate_injected_header_value(&resolved_hdr.header_value)
                .map_err(BackendError::PolicyDenied)?;
            let norm_host = normalize_domain_host(&target.host).ok_or_else(|| {
                BackendError::PolicyDenied(format!(
                    "invalid egress auth_header target host {:?}",
                    target.host
                ))
            })?;
            proxy_cfg
                .injected_headers
                .insert((norm_host, target.port), resolved_hdr);
        }

        let proxy = Arc::new(match &self.dns_resolver {
            Some(resolver) => {
                ProxyServer::try_new(proxy_cfg, Arc::clone(resolver)).map_err(|e| {
                    BackendError::Internal(format!("invalid egress proxy TLS config: {e}"))
                })?
            }
            None => ProxyServer::try_new(proxy_cfg, Arc::new(SystemDnsResolver)).map_err(|e| {
                BackendError::Internal(format!("invalid egress proxy TLS config: {e}"))
            })?,
        });

        let egress_sock = run_dir.join(format!("vsock.sock_{DEFAULT_EGRESS_VSOCK_PORT}"));
        let _ = fs::remove_file(&egress_sock);
        let listener = UnixListener::bind(&egress_sock).map_err(|e| {
            BackendError::Internal(format!("bind egress socket {}: {e}", egress_sock.display()))
        })?;
        fs::set_permissions(&egress_sock, Permissions::from_mode(0o600)).map_err(|e| {
            BackendError::Internal(format!(
                "chmod egress socket {}: {e}",
                egress_sock.display()
            ))
        })?;
        let handle = EgressProxyHandle::spawn(listener, proxy);
        let bridge = EgressVsockBridge {
            cid,
            host_vsock_port: DEFAULT_EGRESS_VSOCK_PORT,
            guest_local_port: DEFAULT_EGRESS_GUEST_LOCAL_PORT,
        };
        Ok((handle, bridge))
    }

    fn bind_private_vsock_listener(path: &Path, label: &str) -> Result<UnixListener, BackendError> {
        let _ = fs::remove_file(path);
        let listener = UnixListener::bind(path).map_err(|e| {
            BackendError::Internal(format!("bind {label} socket {}: {e}", path.display()))
        })?;
        fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|e| {
            BackendError::Internal(format!("chmod {label} socket {}: {e}", path.display()))
        })?;
        Ok(listener)
    }

    fn execute_inner(
        &self,
        req: &WorkspaceExecRequest,
        on_vmm_pid: &dyn Fn(u32),
        on_chunk: &dyn Fn(&str),
    ) -> Result<WorkspaceExecOutcome, BackendError> {
        let rootfs_dir = self.resolve_rootfs(req.rootfs.as_deref())?;
        let egress_pol = self.resolve_egress_policy(req)?;
        if req.planner_unbound
            && egress_pol
                .as_ref()
                .is_some_and(|p| p.allowed_targets.iter().any(|t| t.auth_header.is_some()))
        {
            return Err(BackendError::PolicyDenied(
                "unbound planner cannot invoke auth_header-injected egress policies (fail closed)"
                    .to_string(),
            ));
        }
        if egress_pol.is_some()
            && let Some(ca_pem) = self.extra_ca_pem.as_deref()
        {
            build_tls_client_config(Some(ca_pem)).map_err(|e| {
                BackendError::Internal(format!("invalid extra_ca_pem configuration: {e}"))
            })?;
        }

        let injected_secrets: Option<InjectedSecretDir> = if req.workspace.secrets.is_empty() {
            None
        } else {
            let Some((vault, ram_root)) = &self.secret_vault else {
                return Err(BackendError::PolicyDenied(
                    "workspace declares secrets but alembicd has no secret_vault configured (fail closed)"
                        .to_string(),
                ));
            };
            if !is_ram_backed_mount(ram_root) {
                return Err(BackendError::PolicyDenied(format!(
                    "secret RAM root {} is not a verified tmpfs/ramfs mount (fail closed)",
                    ram_root.display()
                )));
            }
            let _ = sweep_stale_ram_dirs(ram_root, RAM_DIR_PREFIX);
            let ram_guard = create_private_run_dir(ram_root, "alembic-sec")
                .map_err(|e| BackendError::Internal(format!("create secret RAM dir: {e}")))?;
            let ram_dir = ram_guard.path().to_path_buf();
            drop(ram_guard);
            let injected = {
                let guard = vault.lock().map_err(|_| {
                    BackendError::Internal("secret vault lock poisoned".to_string())
                })?;
                guard
                    .inject_many_into_ram_dir(&ram_dir, &req.workspace.id, &req.workspace.secrets)
                    .map_err(|e| {
                        BackendError::PolicyDenied(format!("secret injection failed: {e}"))
                    })?
            };
            Some(injected)
        };

        let _run_guard = create_private_run_dir(&self.runtime_dir, "run").map_err(|e| {
            BackendError::Internal(format!(
                "create run dir under {}: {e}",
                self.runtime_dir.display()
            ))
        })?;
        let run_dir = _run_guard.path().to_path_buf();

        let (egress_proxy_handle, egress_bridge) = match egress_pol {
            Some(pol) => {
                let (h, b) = self.spawn_egress_proxy_for_policy(pol, next_vsock_cid(), &run_dir)?;
                (Some(h), Some(b))
            }
            None => (None, None),
        };

        let mut limits = ResourceLimits::default_for_box(DEFAULT_BOX_MEMORY_MIB);
        limits.strict =
            self.cgroup_strict || std::env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1");

        let cfg = BoxConfig {
            kernel: self.assets.kernel.clone(),
            initramfs: self.assets.initramfs.clone(),
            rootfs_dir,
            state: Some(StateMount {
                host_dir: req.branch_path.clone(),
                read_only: false,
            }),
            secrets_dir: injected_secrets.as_ref().map(|d| d.dir().to_path_buf()),
            vsock: None,
            egress_vsock: egress_bridge,
            planner_vsock: None,
            pty_vsock: None,
            memory_mib: DEFAULT_BOX_MEMORY_MIB,
            cpus: DEFAULT_BOX_CPUS,
            limits: Some(limits),
            runtime_dir: run_dir,
            command_override: req.command.clone(),
            cloud_hypervisor_bin: self.assets.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.assets.virtiofsd_bin.clone(),
        };

        let never = AtomicBool::new(false);
        let cancel_flag = self.shutdown.unwrap_or(&never);
        let res = run_ephemeral_cancellable(&cfg, req.timeout, cancel_flag, on_vmm_pid, |chunk| {
            on_chunk(chunk)
        });
        drop(injected_secrets);
        drop(egress_proxy_handle);
        let outcome = res.map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(WorkspaceExecOutcome {
            exit_code: outcome.exit_code,
            output: outcome.serial_log,
        })
    }
}

impl AgentSessionExecutor for VmmWorkspaceExecutor {
    fn run_agent_session(
        &self,
        req: &AgentSessionRequest,
        input_rx: mpsc::Receiver<AgentIoEvent>,
        on_output: &(dyn Fn(&[u8]) -> bool + Sync),
        cancel: Arc<AtomicBool>,
        spawn_planner_listener: SpawnPlannerListenerFn,
    ) -> Result<AgentSessionOutcome, BackendError> {
        let rootfs_dir = self.resolve_rootfs(Some(&req.rootfs))?;
        let egress_pol = match &req.egress {
            EgressClass::None => None,
            EgressClass::Unrestricted => {
                return Err(BackendError::PolicyDenied(
                    "unrestricted egress is forbidden for Planner Box sessions".to_string(),
                ));
            }
            EgressClass::Restricted { policy_id } => {
                let Some(pol) = self.egress_policies.get(policy_id) else {
                    return Err(BackendError::PolicyDenied(format!(
                        "restricted egress policy '{policy_id}' has no allowlisted targets in alembicd (fail closed)"
                    )));
                };
                if pol.allowed_targets.is_empty() {
                    return Err(BackendError::PolicyDenied(format!(
                        "restricted egress policy '{policy_id}' has empty allowlist (fail closed)"
                    )));
                }
                Some(pol.clone())
            }
        };

        if egress_pol.is_some()
            && let Some(ca_pem) = self.extra_ca_pem.as_deref()
        {
            build_tls_client_config(Some(ca_pem)).map_err(|e| {
                BackendError::Internal(format!("invalid extra_ca_pem configuration: {e}"))
            })?;
        }

        let _run_guard = create_private_run_dir(&self.runtime_dir, "agent").map_err(|e| {
            BackendError::Internal(format!(
                "create agent run dir under {}: {e}",
                self.runtime_dir.display()
            ))
        })?;
        let run_dir = _run_guard.path().to_path_buf();
        let cid = next_vsock_cid();

        let (egress_proxy_handle, egress_bridge) = match egress_pol {
            Some(pol) => {
                let (h, b) = self.spawn_egress_proxy_for_policy(pol, cid, &run_dir)?;
                (Some(h), Some(b))
            }
            None => (None, None),
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let planner_sock = run_dir.join(format!("vsock.sock_{DEFAULT_PLANNER_VSOCK_PORT}"));
        let planner_listener = Self::bind_private_vsock_listener(&planner_sock, "planner")?;
        let planner_thread = spawn_planner_listener(planner_listener, Arc::clone(&stop_flag));

        let pty_sock = run_dir.join(format!("vsock.sock_{DEFAULT_PTY_VSOCK_PORT}"));
        let pty_listener = Self::bind_private_vsock_listener(&pty_sock, "pty")?;
        pty_listener
            .set_nonblocking(true)
            .map_err(|e| BackendError::Internal(format!("set pty listener nonblocking: {e}")))?;

        let mut limits = ResourceLimits::default_for_box(DEFAULT_BOX_MEMORY_MIB);
        limits.strict =
            self.cgroup_strict || std::env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1");

        let cfg = BoxConfig {
            kernel: self.assets.kernel.clone(),
            initramfs: self.assets.initramfs.clone(),
            rootfs_dir,
            state: None,
            secrets_dir: None,
            vsock: None,
            egress_vsock: egress_bridge,
            planner_vsock: Some(HostVsockBridge {
                cid,
                host_vsock_port: DEFAULT_PLANNER_VSOCK_PORT,
            }),
            pty_vsock: Some(HostVsockBridge {
                cid,
                host_vsock_port: DEFAULT_PTY_VSOCK_PORT,
            }),
            memory_mib: DEFAULT_BOX_MEMORY_MIB,
            cpus: DEFAULT_BOX_CPUS,
            limits: Some(limits),
            runtime_dir: run_dir,
            command_override: req.command.clone(),
            cloud_hypervisor_bin: self.assets.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.assets.virtiofsd_bin.clone(),
        };

        let mut running = match boot_box(&cfg) {
            Ok(r) => r,
            Err(e) => {
                stop_flag.store(true, Ordering::Release);
                let _ = planner_thread.join();
                drop(egress_proxy_handle);
                return Err(BackendError::Internal(e.to_string()));
            }
        };

        let deadline = Instant::now() + req.ttl;
        let stop_pty = Arc::clone(&stop_flag);
        let cancel_pty = Arc::clone(&cancel);

        let outcome = std::thread::scope(|scope| {
            let pty_handle = scope.spawn(move || {
                let mut stream = loop {
                    if stop_pty.load(Ordering::Acquire) {
                        return;
                    }
                    match pty_listener.accept() {
                        Ok((s, _)) => {
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                            let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                            break s;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => return,
                    }
                };

                let Ok(mut stream_tx) = stream.try_clone() else {
                    return;
                };
                let stop_in = Arc::clone(&stop_pty);
                let in_handle = thread::spawn(move || {
                    loop {
                        if stop_in.load(Ordering::Acquire) {
                            break;
                        }
                        match input_rx.recv_timeout(Duration::from_millis(100)) {
                            Ok(AgentIoEvent::Input(bytes)) => {
                                if stream_tx.write_all(&bytes).is_err() {
                                    break;
                                }
                                let _ = stream_tx.flush();
                            }
                            Ok(AgentIoEvent::StdinEof) => {
                                // Piped stdin reached EOF; keep session alive until guest exits.
                                break;
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                });

                let mut sanitizer = PtySanitizer::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let clean = sanitizer.push(&buf[..n]);
                            if !clean.is_empty() && !on_output(&clean) {
                                cancel_pty.store(true, Ordering::Release);
                                break;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) =>
                        {
                            if stop_pty.load(Ordering::Acquire) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = in_handle.join();
            });

            let mut timed_out = false;
            let exit_code = loop {
                if let Ok(Some(status)) = running.try_wait_vmm() {
                    let code = if !status.success() {
                        status.code().unwrap_or(1)
                    } else {
                        let serial = running.read_bounded_serial_tail();
                        alembic_vmm::parse_guest_exit_code(&serial).unwrap_or(1)
                    };
                    break code;
                }
                if cancel.load(Ordering::Acquire) || self.is_shutdown() {
                    break 130;
                }
                if Instant::now() >= deadline {
                    timed_out = true;
                    break 124;
                }
                thread::sleep(Duration::from_millis(25));
            };

            // Give the PTY relay a brief moment to drain trailing guest bytes after clean exit.
            if exit_code != 130 && !timed_out {
                let drain = Instant::now() + Duration::from_millis(200);
                while !pty_handle.is_finished() && Instant::now() < drain {
                    thread::sleep(Duration::from_millis(10));
                }
            }

            stop_flag.store(true, Ordering::Release);
            let _ = stop_box(running);
            let _ = pty_handle.join();
            AgentSessionOutcome {
                exit_code,
                timed_out,
            }
        });

        let _ = planner_thread.join();
        drop(egress_proxy_handle);
        Ok(outcome)
    }
}

impl WorkspaceExecutor for VmmWorkspaceExecutor {
    fn execute(&self, req: &WorkspaceExecRequest) -> Result<WorkspaceExecOutcome, BackendError> {
        self.execute_inner(req, &|_| {}, &|_| {})
    }

    fn execute_with_pid_hook(
        &self,
        req: &WorkspaceExecRequest,
        on_vmm_pid: &dyn Fn(u32),
    ) -> Result<WorkspaceExecOutcome, BackendError> {
        self.execute_inner(req, on_vmm_pid, &|_| {})
    }

    fn execute_streaming(
        &self,
        req: &WorkspaceExecRequest,
        on_vmm_pid: &dyn Fn(u32),
        on_chunk: &dyn Fn(&str),
    ) -> Result<WorkspaceExecOutcome, BackendError> {
        self.execute_inner(req, on_vmm_pid, on_chunk)
    }
}

/// Server-side secret vault manager sharing `Arc<Mutex<SecretVault>>` with `VmmWorkspaceExecutor`.
pub struct DaemonSecretManager {
    vault: Arc<Mutex<SecretVault>>,
}

impl DaemonSecretManager {
    pub fn new(vault: Arc<Mutex<SecretVault>>) -> Self {
        Self { vault }
    }
}

impl SecretManager for DaemonSecretManager {
    fn list(&self) -> Result<Vec<SecretSummary>, BackendError> {
        let guard = self
            .vault
            .lock()
            .map_err(|_| BackendError::Internal("secret vault lock poisoned".to_string()))?;
        Ok(guard
            .list()
            .into_iter()
            .map(|(id, consumer_id)| SecretSummary {
                id: id.to_string(),
                consumer_id: consumer_id.to_string(),
            })
            .collect())
    }

    fn set(
        &self,
        id: &str,
        consumer_id: &str,
        value: &[u8],
    ) -> Result<SecretSummary, BackendError> {
        let mut guard = self
            .vault
            .lock()
            .map_err(|_| BackendError::Internal("secret vault lock poisoned".to_string()))?;
        guard
            .seal(id, consumer_id, value)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(SecretSummary {
            id: id.to_string(),
            consumer_id: consumer_id.to_string(),
        })
    }

    fn remove(&self, id: &str) -> Result<bool, BackendError> {
        let mut guard = self
            .vault
            .lock()
            .map_err(|_| BackendError::Internal("secret vault lock poisoned".to_string()))?;
        guard
            .remove(id)
            .map_err(|e| BackendError::Internal(e.to_string()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorCheck {
    pub name: String,
    pub status: DoctorStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
}

fn check_binary_version(name: &str, bin: &Path) -> DoctorCheck {
    match Command::new(bin).arg("--version").output() {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("ok")
                .trim()
                .to_string();
            DoctorCheck {
                name: name.to_string(),
                status: DoctorStatus::Ok,
                detail: format!("{} ({line})", bin.display()),
            }
        }
        Ok(out) => DoctorCheck {
            name: name.to_string(),
            status: DoctorStatus::Fail,
            detail: format!("{} exited with {}", bin.display(), out.status),
        },
        Err(err) => DoctorCheck {
            name: name.to_string(),
            status: DoctorStatus::Fail,
            detail: format!("{} unavailable: {err}", bin.display()),
        },
    }
}

/// Inspect host prerequisites required by `alembicd`.
pub fn run_doctor(root: &Path, driver: &str, cfg: &DaemonConfig) -> DoctorReport {
    let assets = RuntimeAssets::resolve(Some(&cfg.assets));
    let mut checks = Vec::new();

    // 1. /dev/kvm read/write
    let kvm_path = Path::new("/dev/kvm");
    let kvm_check = match fs::OpenOptions::new().read(true).write(true).open(kvm_path) {
        Ok(_) => DoctorCheck {
            name: "kvm".into(),
            status: DoctorStatus::Ok,
            detail: "/dev/kvm accessible (rw)".into(),
        },
        Err(err) => DoctorCheck {
            name: "kvm".into(),
            status: DoctorStatus::Fail,
            detail: format!("/dev/kvm unavailable: {err}"),
        },
    };
    checks.push(kvm_check);

    // 2. cloud-hypervisor & 3. virtiofsd
    checks.push(check_binary_version(
        "cloud_hypervisor",
        &assets.cloud_hypervisor_bin,
    ));
    checks.push(check_binary_version("virtiofsd", &assets.virtiofsd_bin));

    // 4. guest kernel & initramfs
    let kernel_ok = fs::metadata(&assets.kernel).is_ok_and(|m| m.is_file());
    let initramfs_detail = match &assets.initramfs {
        Some(p) if fs::metadata(p).is_ok_and(|m| m.is_file()) => {
            format!(", initramfs={}", p.display())
        }
        Some(p) => format!(", initramfs MISSING ({})", p.display()),
        None => String::new(),
    };
    let initramfs_missing = assets
        .initramfs
        .as_ref()
        .is_some_and(|p| !fs::metadata(p).is_ok_and(|m| m.is_file()));
    checks.push(DoctorCheck {
        name: "guest_kernel".into(),
        status: if kernel_ok && !initramfs_missing {
            DoctorStatus::Ok
        } else {
            DoctorStatus::Fail
        },
        detail: format!("kernel={}{initramfs_detail}", assets.kernel.display()),
    });

    // 5. cgroup v2 delegation
    let strict = cfg.cgroup_strict.unwrap_or(false)
        || std::env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1");
    let cgroup_check = if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        DoctorCheck {
            name: "cgroup_v2".into(),
            status: if strict {
                DoctorStatus::Fail
            } else {
                DoctorStatus::Warn
            },
            detail: "cgroup v2 controller file missing at /sys/fs/cgroup/cgroup.controllers".into(),
        }
    } else {
        match detect_cgroup_parent() {
            Ok(parent) => {
                let ctrls = fs::read_to_string(parent.join("cgroup.controllers"))
                    .unwrap_or_default()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(",");
                let has_all = ["cpu", "memory", "pids"]
                    .iter()
                    .all(|c| ctrls.split(',').any(|x| x == *c));
                let writable = fs::OpenOptions::new()
                    .write(true)
                    .open(parent.join("cgroup.subtree_control"))
                    .is_ok();
                let status = if has_all && writable {
                    DoctorStatus::Ok
                } else if strict {
                    DoctorStatus::Fail
                } else {
                    DoctorStatus::Warn
                };
                DoctorCheck {
                    name: "cgroup_v2".into(),
                    status,
                    detail: format!(
                        "parent={} controllers=[{ctrls}] subtree_writable={writable}",
                        parent.display()
                    ),
                }
            }
            Err(err) => DoctorCheck {
                name: "cgroup_v2".into(),
                status: if strict {
                    DoctorStatus::Fail
                } else {
                    DoctorStatus::Warn
                },
                detail: format!("unable to detect cgroup v2 parent: {err}"),
            },
        }
    };
    checks.push(cgroup_check);

    // 6. storage driver + btrfs squota probe
    let storage_check = match detect_driver(root, driver) {
        Ok(DriverKind::Btrfs) => {
            let btrfs_ok = Command::new("btrfs")
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success());
            let squota_note = if root.exists() {
                match Command::new("btrfs")
                    .args(["qgroup", "show"])
                    .arg(root)
                    .output()
                {
                    Ok(out) if out.status.success() => "qgroup/squota active",
                    _ => "qgroup not yet enabled (enabled on first branch)",
                }
            } else {
                "root directory does not exist yet"
            };
            DoctorCheck {
                name: "storage_driver".into(),
                status: if btrfs_ok {
                    DoctorStatus::Ok
                } else {
                    DoctorStatus::Fail
                },
                detail: format!("btrfs ({}, {squota_note})", root.display()),
            }
        }
        Ok(DriverKind::Dir) => DoctorCheck {
            name: "storage_driver".into(),
            status: if cfg.branch_quota_bytes.is_some() {
                DoctorStatus::Fail
            } else {
                DoctorStatus::Warn
            },
            detail: if cfg.branch_quota_bytes.is_some() {
                format!(
                    "dir fallback at {} cannot enforce configured branch_quota_bytes",
                    root.display()
                )
            } else {
                format!(
                    "dir fallback at {} (no Btrfs CoW or squota isolation)",
                    root.display()
                )
            },
        },
        Err(err) => DoctorCheck {
            name: "storage_driver".into(),
            status: DoctorStatus::Fail,
            detail: err,
        },
    };
    checks.push(storage_check);
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    if let Some(loop_check) = probe_loopback_backing(root, &mountinfo) {
        checks.push(loop_check);
    }

    // 7. workspace rootfs & /dev/vhost-vsock
    let ws_ok = fs::metadata(&assets.workspace_rootfs).is_ok_and(|m| m.is_dir());
    checks.push(DoctorCheck {
        name: "workspace_rootfs".into(),
        status: if ws_ok {
            DoctorStatus::Ok
        } else {
            DoctorStatus::Warn
        },
        detail: format!(
            "{} ({})",
            assets.workspace_rootfs.display(),
            if ws_ok { "present" } else { "missing" }
        ),
    });
    let vsock_ok = Path::new("/dev/vhost-vsock").exists();
    checks.push(DoctorCheck {
        name: "vhost_vsock".into(),
        status: if vsock_ok {
            DoctorStatus::Ok
        } else {
            DoctorStatus::Warn
        },
        detail: if vsock_ok {
            "/dev/vhost-vsock present".into()
        } else {
            "/dev/vhost-vsock missing (vsock egress/services unavailable)".into()
        },
    });

    // 8. secrets RAM root (check existing parent if dir hasn't been created yet)
    let ram_root = cfg
        .secrets_ram_root
        .clone()
        .unwrap_or_else(|| PathBuf::from("/run/alembic/secrets-ram"));
    let ram_probe = if ram_root.exists() {
        ram_root.as_path()
    } else {
        ram_root
            .parent()
            .filter(|p| p.exists())
            .unwrap_or(Path::new("/run"))
    };
    let ram_ok = is_ram_backed_mount(ram_probe);
    checks.push(DoctorCheck {
        name: "secrets_ram_root".into(),
        status: if ram_ok {
            DoctorStatus::Ok
        } else {
            DoctorStatus::Fail
        },
        detail: format!(
            "{} ({})",
            ram_root.display(),
            if ram_ok {
                "verified tmpfs/ramfs"
            } else {
                "NOT RAM-backed"
            }
        ),
    });

    if let (Some(vp), Some(kp)) = (&cfg.secrets_vault, &cfg.secrets_key_file) {
        let kp_ok = fs::OpenOptions::new().read(true).open(kp).is_ok();
        let vp_state = if vp.exists() {
            "present"
        } else {
            "will initialize"
        };
        checks.push(DoctorCheck {
            name: "secrets_vault".into(),
            status: if kp_ok {
                DoctorStatus::Ok
            } else {
                DoctorStatus::Fail
            },
            detail: format!("vault={} ({vp_state}), key_readable={kp_ok}", vp.display()),
        });
    }
    if let Some(ca) = &cfg.extra_ca_cert {
        let ca_ok = fs::read(ca)
            .ok()
            .is_some_and(|pem| build_tls_client_config(Some(&pem)).is_ok());
        checks.push(DoctorCheck {
            name: "extra_ca_cert".into(),
            status: if ca_ok {
                DoctorStatus::Ok
            } else {
                DoctorStatus::Fail
            },
            detail: format!(
                "{} ({})",
                ca.display(),
                if ca_ok {
                    "valid PEM"
                } else {
                    "invalid/unreadable"
                }
            ),
        });
    }

    let ok = checks.iter().all(|c| c.status != DoctorStatus::Fail);
    DoctorReport { ok, checks }
}

pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    for c in &report.checks {
        let tag = match c.status {
            DoctorStatus::Ok => "OK",
            DoctorStatus::Warn => "WARN",
            DoctorStatus::Fail => "FAIL",
        };
        out.push_str(&format!("[{tag:4}] {:18} {}\n", c.name, c.detail));
    }
    out.push_str(if report.ok {
        "doctor: OK\n"
    } else {
        "doctor: FAILED\n"
    });
    out
}

pub const DEFAULT_OCI_CACHE_VOLUME: &str = "oci-cache";

/// Server-side OCI Fetcher Box image manager backed by `OciCacheStore`.
pub struct DaemonImageManager {
    pub state_root: PathBuf,
    pub runtime_dir: PathBuf,
    pub driver_kind: DriverKind,
    pub assets: RuntimeAssets,
    pub cache: OciCacheStore,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    pub extra_egress_targets: Vec<AllowedTarget>,
    pub extra_ca_pem: Option<Vec<u8>>,
    pub branch_quota_bytes: Option<u64>,
    pub cgroup_strict: bool,
    #[cfg(feature = "test-hooks")]
    pub allow_private_ips_for_test: bool,
}

impl DaemonImageManager {
    pub fn new(
        state_root: PathBuf,
        runtime_dir: PathBuf,
        driver_kind: DriverKind,
        assets: RuntimeAssets,
        cache: OciCacheStore,
    ) -> Self {
        Self {
            state_root,
            runtime_dir,
            driver_kind,
            assets,
            cache,
            dns_resolver: None,
            extra_egress_targets: Vec::new(),
            extra_ca_pem: None,
            branch_quota_bytes: None,
            cgroup_strict: false,
            #[cfg(feature = "test-hooks")]
            allow_private_ips_for_test: false,
        }
    }

    fn pull_with_driver<D: CoWDriver>(
        &self,
        driver: D,
        alias: &str,
        image_ref: &str,
    ) -> Result<PulledImageInfo, BackendError> {
        let mut state = StateManager::open(&self.state_root, driver)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        state.set_branch_quota(self.branch_quota_bytes);
        let status = state
            .status()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        if !status
            .volumes
            .iter()
            .any(|v| v.name == DEFAULT_OCI_CACHE_VOLUME)
        {
            state
                .init_volume_with_policy(
                    DEFAULT_OCI_CACHE_VOLUME,
                    VolumeMode::Branchable,
                    Sensitivity::Public,
                    Integrity::Untrusted,
                )
                .map_err(|e| BackendError::Internal(e.to_string()))?;
        }
        let policy = state
            .policy()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let Some(pvol) = policy
            .volumes
            .iter()
            .find(|v| v.id == DEFAULT_OCI_CACHE_VOLUME)
        else {
            return Err(BackendError::PolicyDenied(format!(
                "OCI cache volume '{DEFAULT_OCI_CACHE_VOLUME}' missing from HostPolicy"
            )));
        };
        if pvol.mode != GateVolumeMode::Branchable
            || pvol.sensitivity != Sensitivity::Public
            || pvol.integrity != Integrity::Untrusted
        {
            return Err(BackendError::PolicyDenied(format!(
                "OCI cache volume '{DEFAULT_OCI_CACHE_VOLUME}' must be branchable/public/untrusted (fail closed)"
            )));
        }

        let host = FetcherBoxHost {
            dns_resolver: self.dns_resolver.clone(),
            #[cfg(feature = "test-hooks")]
            allow_private_ips_for_test: self.allow_private_ips_for_test,
            extra_egress_targets: self.extra_egress_targets.clone(),
            extra_ca_pem: self.extra_ca_pem.clone(),
            ..FetcherBoxHost::default()
        };
        let runner = VmmFetcherRunner {
            kernel: self.assets.kernel.clone(),
            initramfs: self.assets.initramfs.clone(),
            fetcher_rootfs: self.assets.oci_fetcher_rootfs.clone(),
            runtime_dir: self.runtime_dir.clone(),
            cloud_hypervisor_bin: self.assets.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.assets.virtiofsd_bin.clone(),
            memory_mib: 512,
            cpus: DEFAULT_BOX_CPUS,
            cgroup_strict: self.cgroup_strict,
        };
        let outcome = host
            .pull_cached_oci_via_microvm(
                &policy,
                &mut state,
                &self.cache,
                &runner,
                alias,
                image_ref,
                DEFAULT_OCI_CACHE_VOLUME,
                "oci-registry",
            )
            .map_err(|e| match e {
                alembic_oci_fetcher::OciError::PolicyDenied(_)
                | alembic_oci_fetcher::OciError::HostileEntries(_) => {
                    BackendError::PolicyDenied(e.to_string())
                }
                _ => BackendError::Internal(e.to_string()),
            })?;
        Ok(PulledImageInfo {
            alias: outcome.image.alias,
            image_ref: outcome.image.image_ref,
            manifest_sha256: outcome.image.manifest_sha256,
            rootfs_path: outcome.image.rootfs_dir.display().to_string(),
            snapshot_id: outcome.image.snapshot_id,
            layer_digests: outcome.image.layer_digests,
            cached_layers_reused: outcome.cached_layers_reused,
        })
    }
}

impl ImageManager for DaemonImageManager {
    fn pull(&self, alias: &str, image_ref: &str) -> Result<PulledImageInfo, BackendError> {
        match self.driver_kind {
            DriverKind::Btrfs => self.pull_with_driver(BtrfsDriver, alias, image_ref),
            DriverKind::Dir => self.pull_with_driver(DirCopyDriver, alias, image_ref),
        }
    }

    fn list(&self) -> Result<Vec<PulledImageInfo>, BackendError> {
        let images = self
            .cache
            .list_images()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(images
            .into_iter()
            .map(|img| PulledImageInfo {
                alias: img.alias,
                image_ref: img.image_ref,
                manifest_sha256: img.manifest_sha256,
                rootfs_path: img.rootfs_dir.display().to_string(),
                snapshot_id: img.snapshot_id,
                layer_digests: img.layer_digests,
                cached_layers_reused: 0,
            })
            .collect())
    }
}

pub fn default_transfer_limits(cfg: &DaemonConfig) -> TransferLimits {
    let base = TransferLimits::default();
    TransferLimits {
        max_bytes: cfg.max_import_bytes.unwrap_or(base.max_bytes),
        max_entries: cfg.max_import_entries.unwrap_or(base.max_entries),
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
        assert_eq!(
            mount_entry_for_path(Path::new("/var/lib/alembic/sub"), info),
            Some(("btrfs".to_string(), "/dev/sdb1".to_string()))
        );
        // Explicit `--driver btrfs` fails closed on non-btrfs or missing CLI.
        assert!(
            detect_driver_with_mountinfo(Path::new("/tmp/foo"), "btrfs", info, true)
                .unwrap_err()
                .contains("refusing to fall back to dir")
        );
        assert!(
            detect_driver_with_mountinfo(Path::new("/var/lib/alembic"), "btrfs", info, false)
                .unwrap_err()
                .contains("btrfs-progs")
        );
        assert_eq!(
            detect_driver_with_mountinfo(Path::new("/var/lib/alembic"), "btrfs", info, true)
                .unwrap(),
            DriverKind::Btrfs
        );
        assert_eq!(
            detect_driver_with_mountinfo(Path::new("/tmp/foo"), "auto", info, true).unwrap(),
            DriverKind::Dir
        );

        let df = "Filesystem     1024-blocks    Used Available Capacity Mounted on\n/dev/sda1        100000000 5000000   2097152       5% /var/lib\n";
        assert_eq!(parse_df_posix_avail_bytes(df), Some(2 * 1024 * 1024 * 1024));

        let warn = evaluate_loopback_backing(
            "/dev/loop0",
            Path::new("/var/lib/alembic-state.img"),
            20 * 1024 * 1024 * 1024,
            1024 * 1024 * 1024,
            4 * 1024 * 1024 * 1024,
        );
        assert_eq!(warn.status, DoctorStatus::Warn);
        assert!(warn.detail.contains("SPARSE OVERCOMMIT"));

        let ok = evaluate_loopback_backing(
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
            "cgroup_strict": true
        }"#;
        fs::write(&cfg_path, valid).unwrap();
        let parsed = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(parsed.egress_policies.len(), 1);
        assert_eq!(parsed.allowed_rootfs.len(), 1);
        assert_eq!(parsed.planner_uid, Some(1001));
        assert_eq!(parsed.branch_quota_bytes, Some(1048576));
        assert_eq!(parsed.cgroup_strict, Some(true));

        let bad_cases = [
            r#"{ "unknown_field": true }"#,
            r#"{ "secrets_vault": "/tmp/v.json" }"#,
            r#"{ "branch_quota_bytes": 0 }"#,
            r#"{ "max_import_bytes": 0 }"#,
            r#"{ "max_import_entries": 0 }"#,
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
}
