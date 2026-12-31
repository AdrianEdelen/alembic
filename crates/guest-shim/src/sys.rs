//! Tightly isolated, documented Linux syscalls for PID 1 guest boot and `AF_VSOCK`.
//!
//! All `unsafe` code in `alembic-guest-shim` lives strictly in this module.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

pub const MS_RDONLY: u64 = 1;
const MS_MOVE: u64 = 0x2000;
const RB_POWER_OFF: i32 = 0x4321_fedc_u32 as i32;

const AF_INET: i32 = 2;
const AF_VSOCK: i32 = 40;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const SOCK_CLOEXEC: i32 = 0o2000000;
const F_DUPFD_CLOEXEC: i32 = 1030;
const VMADDR_CID_HOST: u32 = 2;
const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
const SHUT_WR: i32 = 1;

const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFFLAGS: u64 = 0x8914;
const SIOCSIFADDR: u64 = 0x8916;
const SIOCSIFNETMASK: u64 = 0x891c;
const IFF_UP: i16 = 0x1;
const IFF_RUNNING: i16 = 0x40;

const O_RDWR: i32 = 2;
const O_NOCTTY: i32 = 0o400;
const O_NOFOLLOW: i32 = 0o400000;
const O_CLOEXEC: i32 = 0o2000000;
const TIOCSCTTY: u64 = 0x540e;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCGPTN: u64 = 0x8004_5430;
const TIOCSPTLCK: u64 = 0x4004_5431;

const EINTR: i32 = 4;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;

const PR_SET_DUMPABLE: i32 = 4;
const PR_CAPBSET_DROP: i32 = 24;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const MAX_CAP: u64 = 40;
const UNTRUSTED_UID: u32 = 65_534;
const UNTRUSTED_GID: u32 = 65_534;

#[cfg(target_arch = "x86_64")]
const SYS_FINIT_MODULE: i64 = 313;
#[cfg(target_arch = "aarch64")]
const SYS_FINIT_MODULE: i64 = 273;

#[repr(C)]
struct SockaddrVm {
    svm_family: u16,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_flags: u8,
    svm_zero: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
union IfReqData {
    addr: SockaddrIn,
    flags: i16,
    _pad: [u8; 24],
}

#[repr(C)]
struct Winsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

#[repr(C)]
struct IfReq {
    ifr_name: [u8; 16],
    ifr_ifru: IfReqData,
}

// SAFETY: Standard Linux libc ABI symbols linked into every Linux Rust binary.
unsafe extern "C" {
    fn mount(
        source: *const i8,
        target: *const i8,
        fstype: *const i8,
        flags: u64,
        data: *const core::ffi::c_void,
    ) -> i32;
    fn chroot(path: *const i8) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn sync();
    fn reboot(cmd: i32) -> i32;
    fn syscall(num: i64, ...) -> i64;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const core::ffi::c_void, len: u32) -> i32;
    fn connect(fd: i32, addr: *const core::ffi::c_void, len: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn accept4(fd: i32, addr: *mut core::ffi::c_void, len: *mut u32, flags: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
    fn shutdown(fd: i32, how: i32) -> i32;
    fn ioctl(fd: i32, req: u64, ...) -> i32;
    fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
    fn setgroups(size: usize, list: *const u32) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
    fn open(path: *const i8, flags: i32, ...) -> i32;
    fn lchown(path: *const i8, uid: u32, gid: u32) -> i32;
    fn fchown(fd: i32, uid: u32, gid: u32) -> i32;
    fn fchmod(fd: i32, mode: u32) -> i32;
    fn setsid() -> i32;
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))
}

pub fn is_pid_one() -> bool {
    std::process::id() == 1
}

/// Mount a filesystem with optional mount data string.
/// If `ignore_busy` is true, `EBUSY`/`EEXIST` is treated as success.
pub fn mount_fs_opts(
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
    let cdata = match data {
        Some(d) => Some(cstr(d)?),
        None => None,
    };
    let data_ptr = cdata
        .as_ref()
        .map_or(core::ptr::null(), |c| c.as_ptr().cast());
    // SAFETY: All pointers are valid NUL-terminated C strings (or NULL for `data_ptr`).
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

/// Mount a filesystem. If `ignore_busy` is true, `EBUSY`/`EEXIST` is treated as success.
pub fn mount_fs(
    source: &str,
    target: &str,
    fstype: &str,
    flags: u64,
    ignore_busy: bool,
) -> io::Result<()> {
    mount_fs_opts(source, target, fstype, flags, None, ignore_busy)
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

/// Load an uncompressed `.ko` kernel module via `finit_module(2)`.
pub fn load_module(path: &Path) -> io::Result<()> {
    let file = File::open(path)?;
    let empty = cstr("")?;
    // SAFETY: `file` owns a valid open fd; `empty` is a valid NUL-terminated empty parameter string.
    let rc = unsafe { syscall(SYS_FINIT_MODULE, file.as_raw_fd(), empty.as_ptr(), 0_i32) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(EEXIST) {
        return Ok(());
    }
    Err(err)
}

/// `chroot(2)` into `dir` and `chdir("/")`.
pub fn chroot_into(dir: &str) -> io::Result<()> {
    let cdir = cstr(dir)?;
    // SAFETY: `cdir` is a valid NUL-terminated path.
    let rc = unsafe { chroot(cdir.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    std::env::set_current_dir("/")
}

/// Configure `127.0.0.1/8` and `IFF_UP` on `lo` so loopback apps work without any virtual NIC.
pub fn bring_up_loopback() -> io::Result<()> {
    // SAFETY: Creating an AF_INET datagram socket for ioctl configuration.
    let raw = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a freshly opened valid fd owned exclusively here.
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };

    let mut name = [0u8; 16];
    name[0] = b'l';
    name[1] = b'o';

    let mut addr_req = IfReq {
        ifr_name: name,
        ifr_ifru: IfReqData {
            addr: SockaddrIn {
                sin_family: AF_INET as u16,
                sin_port: 0,
                sin_addr: [127, 0, 0, 1],
                sin_zero: [0; 8],
            },
        },
    };
    // SAFETY: `addr_req` matches Linux `struct ifreq` layout for `SIOCSIFADDR`.
    if unsafe { ioctl(sock.as_raw_fd(), SIOCSIFADDR, &mut addr_req) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut mask_req = IfReq {
        ifr_name: name,
        ifr_ifru: IfReqData {
            addr: SockaddrIn {
                sin_family: AF_INET as u16,
                sin_port: 0,
                sin_addr: [255, 0, 0, 0],
                sin_zero: [0; 8],
            },
        },
    };
    // SAFETY: `mask_req` matches Linux `struct ifreq` layout for `SIOCSIFNETMASK`.
    if unsafe { ioctl(sock.as_raw_fd(), SIOCSIFNETMASK, &mut mask_req) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut flags_req = IfReq {
        ifr_name: name,
        ifr_ifru: IfReqData { flags: 0 },
    };
    // SAFETY: `flags_req` matches Linux `struct ifreq` layout for `SIOCGIFFLAGS`/`SIOCSIFFLAGS`.
    unsafe {
        if ioctl(sock.as_raw_fd(), SIOCGIFFLAGS, &mut flags_req) != 0 {
            return Err(io::Error::last_os_error());
        }
        flags_req.ifr_ifru.flags |= IFF_UP | IFF_RUNNING;
        if ioctl(sock.as_raw_fd(), SIOCSIFFLAGS, &mut flags_req) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Listening `AF_VSOCK` stream socket.
pub struct VsockListener(OwnedFd);

/// Connected `AF_VSOCK` stream socket.
pub struct VsockStream(OwnedFd);

impl VsockListener {
    pub fn bind(port: u32) -> io::Result<Self> {
        // SAFETY: Standard Linux `AF_VSOCK` stream socket creation with `SOCK_CLOEXEC`.
        let raw = unsafe { socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid fd owned by `fd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let addr = SockaddrVm {
            svm_family: AF_VSOCK as u16,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: VMADDR_CID_ANY,
            svm_flags: 0,
            svm_zero: [0; 3],
        };
        let len = core::mem::size_of::<SockaddrVm>() as u32;
        // SAFETY: `addr` matches Linux `struct sockaddr_vm` and lives across `bind`.
        if unsafe { bind(fd.as_raw_fd(), (&addr as *const SockaddrVm).cast(), len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is bound and ready to listen.
        if unsafe { listen(fd.as_raw_fd(), 32) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(fd))
    }

    pub fn accept(&self) -> io::Result<VsockStream> {
        loop {
            // SAFETY: Accepting on a valid listening `AF_VSOCK` fd with null peer addr and `SOCK_CLOEXEC`.
            let raw: RawFd = unsafe {
                accept4(
                    self.0.as_raw_fd(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    SOCK_CLOEXEC,
                )
            };
            if raw < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            // SAFETY: `raw` is a freshly accepted valid fd.
            return Ok(VsockStream(unsafe { OwnedFd::from_raw_fd(raw) }));
        }
    }
}

impl VsockStream {
    /// Connect outbound over `AF_VSOCK` to host CID=2 on `host_port`.
    pub fn connect_host(host_port: u32) -> io::Result<Self> {
        // SAFETY: Standard Linux `AF_VSOCK` stream socket creation with `SOCK_CLOEXEC`.
        let raw = unsafe { socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid fd owned by `fd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let addr = SockaddrVm {
            svm_family: AF_VSOCK as u16,
            svm_reserved1: 0,
            svm_port: host_port,
            svm_cid: VMADDR_CID_HOST,
            svm_flags: 0,
            svm_zero: [0; 3],
        };
        let len = core::mem::size_of::<SockaddrVm>() as u32;
        // SAFETY: `addr` matches Linux `struct sockaddr_vm` and lives across `connect`.
        if unsafe { connect(fd.as_raw_fd(), (&addr as *const SockaddrVm).cast(), len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(fd))
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` on a valid owned fd.
        let raw = unsafe { fcntl(self.0.as_raw_fd(), F_DUPFD_CLOEXEC, 0_i32) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a freshly duplicated valid fd.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(raw) }))
    }

    pub fn shutdown_write(&self) {
        // SAFETY: `shutdown(SHUT_WR)` on a valid connected socket fd.
        let _ = unsafe { shutdown(self.0.as_raw_fd(), SHUT_WR) };
    }
}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: `buf` is valid writable memory of length `buf.len()`.
            let n = unsafe { read(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            // SAFETY: `buf` is valid readable memory of length `buf.len()`.
            let n = unsafe { write(self.0.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Mark PID 1 non-dumpable (`PR_SET_DUMPABLE=0`) so untrusted children without
/// `CAP_SYS_PTRACE` cannot ptrace PID 1 or access `/proc/1/fd/*` and `/proc/1/mem`.
pub fn harden_pid_one() -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` takes integer arguments only.
    let rc = unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Strip all Linux privileges from the untrusted child process before `execve`:
/// 1. Set `PR_SET_DUMPABLE=0`.
/// 2. Drop every capability `0..=40` from the bounding set (`PR_CAPBSET_DROP`) with zero exceptions.
/// 3. Clear supplementary groups (`setgroups(0, NULL)`).
/// 4. Drop GID and UID to `65534:65534` (`nobody:nogroup`), which also zeroes effective/permitted
///    capability sets in Linux.
/// 5. Re-assert `PR_SET_DUMPABLE=0` and set `PR_SET_NO_NEW_PRIVS=1`.
///
/// Fails closed if any syscall returns non-zero (except `EINVAL` on `PR_CAPBSET_DROP` for
/// capability numbers above the running kernel's `CAP_LAST_CAP`).
pub fn drop_untrusted_app_privileges() -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` is async-signal-safe and takes scalar args.
    if unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for cap in 0..=MAX_CAP {
        // SAFETY: `prctl(PR_CAPBSET_DROP, cap, ...)` is async-signal-safe and takes scalar args.
        if unsafe { prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) } != 0 {
            let err = io::Error::last_os_error();
            // Ignore EINVAL on kernels with CAP_LAST_CAP < MAX_CAP; fail closed on all other errors.
            if err.raw_os_error() != Some(EINVAL) {
                return Err(err);
            }
        }
    }
    // SAFETY: `setgroups(0, NULL)` clears supplementary groups and is async-signal-safe.
    if unsafe { setgroups(0, core::ptr::null()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `setgid(65534)` drops GID while the process still holds `CAP_SETGID`.
    if unsafe { setgid(UNTRUSTED_GID) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `setuid(65534)` permanently drops root UID and zeroes effective/permitted caps.
    if unsafe { setuid(UNTRUSTED_UID) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Re-assert non-dumpable after UID transition; async-signal-safe.
    if unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, ...)` is async-signal-safe.
    if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Register `drop_untrusted_app_privileges` via `CommandExt::pre_exec`.
///
/// Keeps all `unsafe` code inside `sys.rs`.
pub fn set_untrusted_pre_exec(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: `drop_untrusted_app_privileges` invokes only async-signal-safe Linux syscalls
    // (`prctl`, `setgroups`, `setgid`, `setuid`) with scalar/null arguments.
    unsafe {
        cmd.pre_exec(drop_untrusted_app_privileges);
    }
}

/// Allocated Unix98 PTY pair owned for launching an unprivileged interactive guest child.
pub struct GuestPty {
    pub master: File,
    pub slave_in: File,
    pub slave_out: File,
    pub slave_err: File,
}

/// Allocate and unlock a Unix98 PTY pair with slave owned by `65534:65534` (`0o600`).
pub fn open_guest_pty() -> io::Result<GuestPty> {
    let ptmx_paths = ["/dev/pts/ptmx", "/dev/ptmx"];
    let mut last_err = None;
    let mut master_fd = None;
    for candidate in ptmx_paths {
        let cpath = cstr(candidate)?;
        // SAFETY: `cpath` is a valid NUL-terminated path with scalar open flags.
        let raw = unsafe { open(cpath.as_ptr(), O_RDWR | O_NOCTTY | O_CLOEXEC) };
        if raw >= 0 {
            // SAFETY: `raw` is a freshly opened valid fd owned exclusively here.
            master_fd = Some(unsafe { OwnedFd::from_raw_fd(raw) });
            break;
        }
        last_err = Some(io::Error::last_os_error());
    }
    let master_fd = master_fd.ok_or_else(|| {
        last_err.unwrap_or_else(|| io::Error::other("failed to open /dev/pts/ptmx or /dev/ptmx"))
    })?;

    let mut unlock: i32 = 0;
    // SAFETY: `TIOCSPTLCK` reads an `i32` lock flag from `unlock`.
    if unsafe { ioctl(master_fd.as_raw_fd(), TIOCSPTLCK, &mut unlock) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pty_num: u32 = 0;
    // SAFETY: `TIOCGPTN` writes the allocated PTY slave index into `pty_num`.
    if unsafe { ioctl(master_fd.as_raw_fd(), TIOCGPTN, &mut pty_num) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let slave_path = cstr(&format!("/dev/pts/{pty_num}"))?;
    // SAFETY: `slave_path` is a valid NUL-terminated `/dev/pts/<N>` path; `O_NOFOLLOW` prevents symlink traversal.
    let slave_raw = unsafe {
        open(
            slave_path.as_ptr(),
            O_RDWR | O_NOCTTY | O_NOFOLLOW | O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `slave_raw` is a freshly opened valid fd owned exclusively here.
    let slave_fd = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    if is_pid_one() {
        // SAFETY: Setting ownership/mode on the newly allocated slave PTY fd.
        if unsafe { fchown(slave_fd.as_raw_fd(), UNTRUSTED_UID, UNTRUSTED_GID) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: Restricting slave PTY mode to owner read/write only (`0o600`).
    if unsafe { fchmod(slave_fd.as_raw_fd(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let master = File::from(master_fd);
    let slave_in = File::from(slave_fd);
    let slave_out = slave_in.try_clone()?;
    let slave_err = slave_in.try_clone()?;
    Ok(GuestPty {
        master,
        slave_in,
        slave_out,
        slave_err,
    })
}

/// Update the window size (`TIOCSWINSZ`) on a Unix98 PTY master fd.
pub fn set_pty_winsize(master: &File, rows: u16, cols: u16) -> io::Result<()> {
    let ws = Winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `master` is a valid open PTY master fd and `ws` matches Linux `struct winsize`.
    if unsafe { ioctl(master.as_raw_fd(), TIOCSWINSZ, &ws) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Set ownership of `path` itself (never following symlinks) to `UNTRUSTED_UID:UNTRUSTED_GID` (`65534:65534`).
pub fn chown_untrusted(path: &Path) -> io::Result<()> {
    let s = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 path"))?;
    let cpath = cstr(s)?;
    // SAFETY: `cpath` is a valid NUL-terminated path and UID/GID are scalars; `lchown` never follows symlinks.
    if unsafe { lchown(cpath.as_ptr(), UNTRUSTED_UID, UNTRUSTED_GID) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Create a new session, attach stdin (fd 0, the PTY slave) as controlling terminal, and drop
/// all root privileges/capabilities before `execve`.
pub fn set_untrusted_pty_pre_exec(cmd: &mut std::process::Command, drop_privs: bool) {
    use std::os::unix::process::CommandExt;
    // SAFETY: `setsid`, `ioctl(0, TIOCSCTTY, 0)`, and `drop_untrusted_app_privileges` are all
    // async-signal-safe syscalls taking scalar/null arguments.
    unsafe {
        cmd.pre_exec(move || {
            if setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if ioctl(0, TIOCSCTTY, 0_i32) != 0 {
                return Err(io::Error::last_os_error());
            }
            if drop_privs {
                drop_untrusted_app_privileges()?;
            }
            Ok(())
        });
    }
}

/// Terminate all non-PID-1 processes inside the guest before emitting final exit status.
pub fn kill_all_others() {
    if is_pid_one() {
        // SAFETY: As PID 1, `kill(-1, SIGKILL)` terminates every other guest process safely.
        unsafe {
            let _ = kill(-1, 9);
        }
    }
}

/// Sync all filesystems and power off the microVM (`RB_POWER_OFF`).
pub fn sync_and_poweroff() -> ! {
    // SAFETY: Calling Linux `sync(2)` and `reboot(RB_POWER_OFF)` as PID 1 on shutdown.
    unsafe {
        sync();
        reboot(RB_POWER_OFF);
    }
    std::process::exit(0)
}
