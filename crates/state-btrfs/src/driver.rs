use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::Command;

use crate::{Result, StateError};

/// Narrow 4-method CoW storage driver boundary (ADR-0003).
pub trait CoWDriver {
    fn create_subvol(&self, path: &Path) -> Result<()>;
    fn snapshot(&self, src: &Path, dst: &Path, readonly: bool) -> Result<()>;
    fn seal_ro(&self, path: &Path) -> Result<()>;
    fn delete_subvol(&self, path: &Path) -> Result<()>;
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
        run_btrfs(
            Command::new("btrfs")
                .args(["subvolume", "delete"])
                .arg(path),
        )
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
    fs::create_dir(dst)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o755))?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            copy_tree_writable(&src_path, &dst_path)?;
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

/// Recursively strips or restores owner write permissions without following symlinks.
fn set_tree_readonly(path: &Path, readonly: bool) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Ok(());
    }
    if ft.is_dir() {
        if !readonly {
            let mode = meta.permissions().mode() | 0o700;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        }
        for entry in fs::read_dir(path)? {
            set_tree_readonly(&entry?.path(), readonly)?;
        }
        if readonly {
            let mode = meta.permissions().mode() & !0o222;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        }
    } else if ft.is_file() {
        let mode = if readonly {
            meta.permissions().mode() & !0o222
        } else {
            meta.permissions().mode() | 0o200
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

/// Flushes a directory entry table to durable storage.
pub(crate) fn fsync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Recursively fsyncs all regular files and directories under `root` without following symlinks.
pub(crate) fn fsync_tree(root: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(root)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Ok(());
    }
    if ft.is_dir() {
        for entry in fs::read_dir(root)? {
            fsync_tree(&entry?.path())?;
        }
        fsync_dir(root)?;
    } else if ft.is_file() {
        File::open(root)?.sync_all()?;
    }
    Ok(())
}
