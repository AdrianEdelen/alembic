//! Tightly isolated, documented Linux syscalls for Alembic appliance PID 1 boot.
//!
//! All `unsafe` code in `alembic-appliance-init` lives strictly in this module.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

const MS_MOVE: u64 = 0x2000;
const RB_POWER_OFF: i32 = 0x4321_fedc_u32 as i32;
const WNOHANG: i32 = 1;

const EINTR: i32 = 4;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const ENODEV: i32 = 19;
const EOPNOTSUPP: i32 = 95;

#[cfg(target_arch = "x86_64")]
const SYS_FINIT_MODULE: i64 = 313;
#[cfg(target_arch = "aarch64")]
const SYS_FINIT_MODULE: i64 = 273;

// SAFETY: Standard Linux libc ABI symbols linked into every Linux Rust binary.
unsafe extern "C" {
    fn mount(
        source: *const i8,
        target: *const i8,
        fstype: *const i8,
        flags: u64,
        data: *const core::ffi::c_void,
    ) -> i32;
    fn umount2(target: *const i8, flags: i32) -> i32;
    fn chroot(path: *const i8) -> i32;
    fn sync();
    fn reboot(cmd: i32) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn syscall(num: i64, ...) -> i64;
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))
}

pub fn is_pid_one() -> bool {
    std::process::id() == 1
}

/// Mount a filesystem with optional mount data (e.g. `"size=1536M"`).
/// When `ignore_busy` is true, `EBUSY`/`EEXIST` is treated as success.
pub fn mount_fs(
    source: &str,
    target: &str,
    fstype: &str,
    flags: u64,
    data: Option<&str>,
    ignore_busy: bool,
) -> io::Result<()> {
    let src = cstr(source)?;
    let tgt = cstr(target)?;
    let fs = cstr(fstype)?;
    let data_c = match data {
        Some(d) => Some(cstr(d)?),
        None => None,
    };
    let data_ptr = data_c
        .as_ref()
        .map_or(core::ptr::null(), |c| c.as_ptr().cast());
    // SAFETY: All pointers are valid NUL-terminated C strings or NULL.
    let rc = unsafe { mount(src.as_ptr(), tgt.as_ptr(), fs.as_ptr(), flags, data_ptr) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if ignore_busy && matches!(err.raw_os_error(), Some(EBUSY) | Some(EEXIST)) {
        return Ok(());
    }
    Err(err)
}

/// Move an existing mount point to a new directory (`MS_MOVE`).
pub fn mount_move(source: &str, target: &str) -> io::Result<()> {
    let src = cstr(source)?;
    let tgt = cstr(target)?;
    // SAFETY: `src` and `tgt` are valid NUL-terminated C strings; fstype/data unused for MS_MOVE.
    let rc = unsafe {
        mount(
            src.as_ptr(),
            tgt.as_ptr(),
            core::ptr::null(),
            MS_MOVE,
            core::ptr::null(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Unmount a filesystem via `umount2(target, 0)`.
pub fn umount(target: &str) -> io::Result<()> {
    let tgt = cstr(target)?;
    // SAFETY: `tgt` is a valid NUL-terminated path string.
    let rc = unsafe { umount2(tgt.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `chroot(".")` into the current working directory and `chdir("/")`.
pub fn chroot_cwd() -> io::Result<()> {
    let dot = cstr(".")?;
    // SAFETY: `dot` is a valid NUL-terminated path.
    let rc = unsafe { chroot(dot.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    std::env::set_current_dir("/")
}

/// Load an uncompressed `.ko` kernel module via `finit_module(2)`.
/// Ignores `EEXIST` (already loaded) and `ENODEV`/`EOPNOTSUPP` (mismatched CPU KVM modules).
pub fn load_module(path: &Path) -> io::Result<()> {
    let file = File::open(path)?;
    let empty = cstr("")?;
    // SAFETY: `file` owns a valid open fd; `empty` is a valid NUL-terminated parameter string.
    let rc = unsafe { syscall(SYS_FINIT_MODULE, file.as_raw_fd(), empty.as_ptr(), 0_i32) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(EEXIST) | Some(ENODEV) | Some(EOPNOTSUPP)
    ) {
        return Ok(());
    }
    Err(err)
}

/// Flush all dirty filesystem buffers to disk.
pub fn sync_fs() {
    // SAFETY: `sync(2)` has no preconditions and always succeeds.
    unsafe {
        sync();
    }
}

/// Reap all exited child/orphan processes without blocking (`waitpid(-1, WNOHANG)`).
/// Returns the number of reaped zombie processes.
pub fn reap_zombies() -> usize {
    let mut reaped = 0usize;
    loop {
        let mut status: i32 = 0;
        // SAFETY: `status` is a valid stack pointer and `WNOHANG` guarantees non-blocking return.
        let pid = unsafe { waitpid(-1, &mut status, WNOHANG) };
        if pid > 0 {
            reaped += 1;
        } else if pid < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        } else {
            break;
        }
    }
    reaped
}

/// Sync all filesystems and power off the machine (`RB_POWER_OFF`).
pub fn poweroff() -> ! {
    // SAFETY: Calling Linux `sync(2)` and `reboot(RB_POWER_OFF)` as PID 1 on shutdown.
    unsafe {
        sync();
        reboot(RB_POWER_OFF);
    }
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reap_zombies_is_nonblocking_when_idle() {
        assert_eq!(reap_zombies(), 0);
    }
}
