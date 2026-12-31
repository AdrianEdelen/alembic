//! Declarative host daemon configuration, storage driver selection, and socket binding.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use alembic_egress_proxy::{
    EgressPolicy, normalize_domain_host, validate_injected_header_name,
    validate_injected_header_value,
};
use alembic_gatekeeper::validate_id;
use serde::{Deserialize, Serialize};
use state_btrfs::TransferLimits;

use crate::RuntimeAssetsConfig;

pub const DEFAULT_CGROUP_STRICT: bool = true;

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

pub(crate) fn mount_entry_for_path(path: &Path, mountinfo: &str) -> Option<(String, String)> {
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
pub(crate) fn mount_fstype_for_path(path: &Path, mountinfo: &str) -> Option<String> {
    mount_entry_for_path(path, mountinfo).map(|(fs, _)| fs)
}

pub(crate) fn loopback_backing_info(
    root: &Path,
    mountinfo: &str,
) -> Option<(String, PathBuf, fs::Metadata)> {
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

pub(crate) fn detect_driver_with_mountinfo(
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
    pub box_memory_mib: Option<u32>,
    #[serde(default)]
    pub agent_memory_mib: Option<u32>,
    #[serde(default)]
    pub box_cpus: Option<u32>,
    #[serde(default)]
    pub box_pids_max: Option<u32>,
    #[serde(default)]
    pub egress_io_timeout_secs: Option<u64>,
    #[serde(default)]
    pub assets: RuntimeAssetsConfig,
}

impl DaemonConfig {
    pub fn effective_cgroup_strict(&self) -> bool {
        self.cgroup_strict.unwrap_or(DEFAULT_CGROUP_STRICT)
            || std::env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1")
    }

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
        if self.box_memory_mib == Some(0) {
            return Err("box_memory_mib must be > 0".into());
        }
        if self.agent_memory_mib == Some(0) {
            return Err("agent_memory_mib must be > 0".into());
        }
        if self.box_cpus == Some(0) {
            return Err("box_cpus must be > 0".into());
        }
        if self.box_pids_max == Some(0) {
            return Err("box_pids_max must be > 0".into());
        }
        Ok(())
    }
}

pub fn default_transfer_limits(cfg: &DaemonConfig) -> TransferLimits {
    let base = TransferLimits::default();
    TransferLimits {
        max_bytes: cfg.max_import_bytes.unwrap_or(base.max_bytes),
        max_entries: cfg.max_import_entries.unwrap_or(base.max_entries),
    }
}
