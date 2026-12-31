//! Host prerequisite checks (`alembicd doctor`).

#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use alembic_control_api::{resolve_group_gid_from_etc, resolve_user_from_passwd};
use alembic_egress_proxy::build_tls_client_config;
use alembic_secret_broker::is_ram_backed_mount;
use alembic_vmm::cgroup::detect_cgroup_parent;
use serde::{Deserialize, Serialize};

use crate::RuntimeAssets;
use crate::daemon::config::{DaemonConfig, DriverKind, detect_driver, loopback_backing_info};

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

pub(crate) fn parse_df_posix_avail_bytes(stdout: &str) -> Option<u64> {
    let line = stdout.lines().nth(1)?;
    let avail_kib = line.split_whitespace().nth(3)?.parse::<u64>().ok()?;
    avail_kib.checked_mul(1024)
}

pub(crate) fn evaluate_loopback_backing(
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

    // 5. cgroup v2 delegation (including no-internal-processes check)
    let strict = cfg.effective_cgroup_strict();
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
                let subtree_enabled = fs::read_to_string(parent.join("cgroup.subtree_control"))
                    .unwrap_or_default();
                let all_enabled = ["cpu", "memory", "pids"]
                    .iter()
                    .all(|c| subtree_enabled.split_whitespace().any(|x| x == *c));
                let procs_non_empty = fs::read_to_string(parent.join("cgroup.procs"))
                    .is_ok_and(|s| !s.trim().is_empty());
                let writable = fs::OpenOptions::new()
                    .write(true)
                    .open(parent.join("cgroup.subtree_control"))
                    .is_ok();
                let internal_procs_block = procs_non_empty && !all_enabled;
                let status = if has_all && writable && !internal_procs_block {
                    DoctorStatus::Ok
                } else if strict {
                    DoctorStatus::Fail
                } else {
                    DoctorStatus::Warn
                };
                let hint = if internal_procs_block {
                    " (internal processes present; set DelegateSubgroup=init.scope)"
                } else {
                    ""
                };
                DoctorCheck {
                    name: "cgroup_v2".into(),
                    status,
                    detail: format!(
                        "parent={} controllers=[{ctrls}] subtree_writable={writable} internal_procs={procs_non_empty}{hint}",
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

    if cfg.operator_group.is_some()
        || cfg.planner_user.is_some()
        || cfg.planner_group.is_some()
    {
        let mut id_errs = Vec::new();
        if let Some(ref g) = cfg.operator_group
            && let Err(e) = resolve_group_gid_from_etc(g)
        {
            id_errs.push(format!("operator_group '{g}': {e}"));
        }
        if let Some(ref u) = cfg.planner_user
            && let Err(e) = resolve_user_from_passwd(u)
        {
            id_errs.push(format!("planner_user '{u}': {e}"));
        }
        if let Some(ref g) = cfg.planner_group
            && let Err(e) = resolve_group_gid_from_etc(g)
        {
            id_errs.push(format!("planner_group '{g}': {e}"));
        }
        checks.push(DoctorCheck {
            name: "identities".into(),
            status: if id_errs.is_empty() {
                DoctorStatus::Ok
            } else {
                DoctorStatus::Fail
            },
            detail: if id_errs.is_empty() {
                "configured operator/planner users and groups present".into()
            } else {
                id_errs.join("; ")
            },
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
