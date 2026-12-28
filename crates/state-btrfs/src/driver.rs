use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use crate::{Result, StateError};

const MAX_TREE_DEPTH: usize = 64;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o400000;

/// Narrow CoW storage driver boundary with optional Btrfs qgroup quotas.
pub trait CoWDriver {
    fn create_subvol(&self, path: &Path) -> Result<()>;
    fn snapshot(&self, src: &Path, dst: &Path, readonly: bool) -> Result<()>;
    fn seal_ro(&self, path: &Path) -> Result<()>;
    fn delete_subvol(&self, path: &Path) -> Result<()>;

    fn enable_quota(&self, _root: &Path) -> Result<()> {
        Ok(())
    }

    fn set_subvol_quota(&self, _subvol: &Path, _max_bytes: u64) -> Result<()> {
        Ok(())
    }
}

/// Pure helper returning direct `btrfs` argv tokens for `btrfs quota enable <root>`.
pub fn build_btrfs_quota_enable_args(root: &Path) -> Vec<String> {
    vec!["quota".into(), "enable".into(), root.display().to_string()]
}

/// Pure helper returning direct `btrfs` argv tokens for `btrfs quota enable -s <root>` (squota).
pub fn build_btrfs_quota_enable_simple_args(root: &Path) -> Vec<String> {
    vec![
        "quota".into(),
        "enable".into(),
        "-s".into(),
        root.display().to_string(),
    ]
}

/// Pure helper returning direct `btrfs` argv tokens for `btrfs qgroup destroy <qgroupid> <root>`.
pub fn build_btrfs_qgroup_destroy_args(qgroupid: &str, root: &Path) -> Vec<String> {
    vec![
        "qgroup".into(),
        "destroy".into(),
        qgroupid.into(),
        root.display().to_string(),
    ]
}

/// Parses `Subvolume ID: <n>` from `btrfs subvolume show <path>` stdout.
pub fn parse_subvol_id(show_stdout: &str) -> Option<u64> {
    for line in show_stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix("Subvolume ID:") {
            return rest.trim().parse::<u64>().ok();
        }
    }
    None
}

/// Pure helper returning direct `btrfs` argv tokens for `btrfs qgroup limit <max_bytes> <subvol>`.
pub fn build_btrfs_quota_args(subvol: &Path, max_bytes: u64) -> Vec<String> {
    vec![
        "qgroup".into(),
        "limit".into(),
        max_bytes.to_string(),
        subvol.display().to_string(),
    ]
}

fn is_quota_already_enabled(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("already enabled") || lower.contains("file exists") || lower.contains("eexist")
}

fn is_simple_quota_unsupported(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("invalid option")
        || lower.contains("unrecognized option")
        || lower.contains("unknown option")
        || lower.contains("not supported")
        || lower.contains("invalid argument")
        || lower.contains("eopnotsupp")
        || lower.contains("einval")
}

/// Real Btrfs driver invoking `btrfs-progs` directly without any shell wrapper.
#[derive(Debug, Default, Clone, Copy)]
pub struct BtrfsDriver;

fn run_btrfs(cmd: &mut Command) -> Result<()> {
    let output = cmd
        .output()
        .map_err(|e| StateError::Driver(format!("failed to execute btrfs: {e}")))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(StateError::Driver(format!(
            "{cmd:?} failed ({}): {stderr}",
            output.status
        )))
    }
}

impl CoWDriver for BtrfsDriver {
    fn create_subvol(&self, path: &Path) -> Result<()> {
        run_btrfs(
            Command::new("btrfs")
                .args(["subvolume", "create"])
                .arg(path),
        )
    }

    fn snapshot(&self, src: &Path, dst: &Path, readonly: bool) -> Result<()> {
        let mut cmd = Command::new("btrfs");
        cmd.args(["subvolume", "snapshot"]);
        if readonly {
            cmd.arg("-r");
        }
        run_btrfs(cmd.arg(src).arg(dst))
    }

    fn seal_ro(&self, path: &Path) -> Result<()> {
        run_btrfs(
            Command::new("btrfs")
                .args(["property", "set", "-ts"])
                .arg(path)
                .args(["ro", "true"]),
        )
    }

    fn delete_subvol(&self, path: &Path) -> Result<()> {
        let subvol_id = Command::new("btrfs")
            .args(["subvolume", "show"])
            .arg(path)
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| parse_subvol_id(&String::from_utf8_lossy(&out.stdout)));

        run_btrfs(
            Command::new("btrfs")
                .args(["subvolume", "delete", "-c"])
                .arg(path),
        )?;

        if let Some(id) = subvol_id {
            let fs_root = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("/var/lib/alembic"));
            let qgroupid = format!("0/{id}");
            let _ = Command::new("btrfs")
                .args(build_btrfs_qgroup_destroy_args(&qgroupid, fs_root))
                .output();
        }
        Ok(())
    }

    fn enable_quota(&self, root: &Path) -> Result<()> {
        let mut simple_cmd = Command::new("btrfs");
        simple_cmd.args(build_btrfs_quota_enable_simple_args(root));
        let simple_out = simple_cmd
            .output()
            .map_err(|e| StateError::Driver(format!("failed to execute btrfs: {e}")))?;
        if simple_out.status.success() {
            return Ok(());
        }
        let simple_stderr = String::from_utf8_lossy(&simple_out.stderr)
            .trim()
            .to_string();
        if is_quota_already_enabled(&simple_stderr) {
            return Ok(());
        }
        if is_simple_quota_unsupported(&simple_stderr) {
            let mut fallback_cmd = Command::new("btrfs");
            fallback_cmd.args(build_btrfs_quota_enable_args(root));
            let fallback_out = fallback_cmd
                .output()
                .map_err(|e| StateError::Driver(format!("failed to execute btrfs: {e}")))?;
            if fallback_out.status.success() {
                return Ok(());
            }
            let fallback_stderr = String::from_utf8_lossy(&fallback_out.stderr)
                .trim()
                .to_string();
            if is_quota_already_enabled(&fallback_stderr) {
                return Ok(());
            }
            return Err(StateError::Driver(format!(
                "{fallback_cmd:?} failed ({}): {fallback_stderr}",
                fallback_out.status
            )));
        }
        Err(StateError::Driver(format!(
            "{simple_cmd:?} failed ({}): {simple_stderr}",
            simple_out.status
        )))
    }

    fn set_subvol_quota(&self, subvol: &Path, max_bytes: u64) -> Result<()> {
        run_btrfs(Command::new("btrfs").args(build_btrfs_quota_args(subvol, max_bytes)))
    }
}

/// Pure-Rust directory-copy fallback strictly for unprivileged sandbox unit tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct DirCopyDriver;

impl CoWDriver for DirCopyDriver {
    fn create_subvol(&self, path: &Path) -> Result<()> {
        fs::create_dir(path)?;
        Ok(())
    }

    fn snapshot(&self, src: &Path, dst: &Path, readonly: bool) -> Result<()> {
        copy_tree_writable(src, dst)?;
        if readonly {
            self.seal_ro(dst)?;
        }
        Ok(())
    }

    fn seal_ro(&self, path: &Path) -> Result<()> {
        set_tree_readonly(path, true)?;
        Ok(())
    }

    fn delete_subvol(&self, path: &Path) -> Result<()> {
        if path.exists() {
            set_tree_readonly(path, false)?;
            fs::remove_dir_all(path)?;
        }
        Ok(())
    }
}

fn copy_tree_writable(src: &Path, dst: &Path) -> io::Result<()> {
    copy_tree_writable_depth(src, dst, 0)
}

fn copy_tree_writable_depth(src: &Path, dst: &Path, depth: usize) -> io::Result<()> {
    if depth > MAX_TREE_DEPTH {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("directory nesting exceeds limit ({MAX_TREE_DEPTH})"),
        ));
    }
    fs::create_dir(dst)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o755))?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            copy_tree_writable_depth(&src_path, &dst_path, depth + 1)?;
        } else if ft.is_symlink() {
            symlink(fs::read_link(&src_path)?, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path)?;
            let mode = meta.permissions().mode() | 0o200;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

/// Iteratively strips or restores owner write permissions without following symlinks.
/// Uses an explicit heap stack so deleting a hostile deeply-nested guest branch never
/// stack-overflows or fails cleanup.
fn set_tree_readonly(path: &Path, readonly: bool) -> io::Result<()> {
    let mut stack = vec![(path.to_path_buf(), false)];
    while let Some((cur, post_order)) = stack.pop() {
        let meta = fs::symlink_metadata(&cur)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if post_order {
                if readonly {
                    let mode = meta.permissions().mode() & !0o222;
                    fs::set_permissions(&cur, fs::Permissions::from_mode(mode))?;
                }
                continue;
            }
            if !readonly {
                let mode = meta.permissions().mode() | 0o700;
                fs::set_permissions(&cur, fs::Permissions::from_mode(mode))?;
            }
            if readonly {
                stack.push((cur.clone(), true));
            }
            for entry in fs::read_dir(&cur)? {
                stack.push((entry?.path(), false));
            }
        } else if ft.is_file() {
            let mode = if readonly {
                meta.permissions().mode() & !0o222
            } else {
                meta.permissions().mode() | 0o200
            };
            fs::set_permissions(&cur, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

/// Flushes a directory entry table to durable storage.
pub(crate) fn fsync_dir(dir: &Path) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(dir)?
        .sync_all()
}

/// Recursively fsyncs all regular files and directories under `root` without following symlinks.
pub(crate) fn fsync_tree(root: &Path) -> io::Result<()> {
    fsync_tree_depth(root, 0)
}

fn fsync_tree_depth(root: &Path, depth: usize) -> io::Result<()> {
    if depth > MAX_TREE_DEPTH {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("directory nesting exceeds limit ({MAX_TREE_DEPTH})"),
        ));
    }
    let meta = fs::symlink_metadata(root)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Ok(());
    }
    if ft.is_dir() {
        for entry in fs::read_dir(root)? {
            fsync_tree_depth(&entry?.path(), depth + 1)?;
        }
        fsync_dir(root)?;
    } else if ft.is_file() {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(root)?;
        if f.metadata()?.file_type().is_file() {
            f.sync_all()?;
        }
    }
    Ok(())
}
