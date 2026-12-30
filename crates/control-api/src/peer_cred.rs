//! Minimal Linux `SO_PEERCRED` wrapper over Unix domain sockets (zero external crate deps).

#![deny(unsafe_code)]

#[cfg(not(target_os = "linux"))]
compile_error!("alembic-control-api peer_cred requires Linux SO_PEERCRED");

use std::ffi::{c_int, c_void};
use std::io;
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86",
    target_arch = "arm"
)))]
compile_error!("verify SOL_SOCKET/SO_PEERCRED/SIGINT/SIGTERM constants for this Linux arch");

const SOL_SOCKET: c_int = 1;
const SO_PEERCRED: c_int = 17;
const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: c_int) {
    // Async-signal-safe: single relaxed atomic store with no allocations or locks.
    SHUTDOWN_FLAG.store(true, Ordering::Relaxed);
}

/// Kernel-verified credentials of a connected Unix domain socket peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[repr(C)]
struct LinuxUCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[allow(unsafe_code)]
unsafe extern "C" {
    fn getsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;

    fn geteuid() -> u32;

    fn signal(signum: c_int, handler: extern "C" fn(c_int)) -> usize;
}

/// Query kernel-enforced peer credentials (`SO_PEERCRED`) on a connected `UnixStream`.
pub fn peer_cred(stream: &UnixStream) -> io::Result<PeerCred> {
    let mut cred = LinuxUCred {
        pid: -1,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = size_of::<LinuxUCred>() as u32;

    #[allow(unsafe_code)]
    // SAFETY: `stream.as_raw_fd()` is a valid open socket fd for the duration of this call;
    // `cred` is a properly aligned `#[repr(C)]` `struct ucred` buffer of size `len`, and `len`
    // is initialized to `size_of::<LinuxUCred>()`.
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&raw mut cred).cast::<c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<LinuxUCred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected SO_PEERCRED payload length: {len}"),
        ));
    }
    let Ok(pid) = u32::try_from(cred.pid) else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "kernel returned negative SO_PEERCRED pid",
        ));
    };
    if cred.uid == u32::MAX || cred.gid == u32::MAX {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "kernel returned unmapped SO_PEERCRED uid/gid",
        ));
    }
    Ok(PeerCred {
        pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// Return the effective UID of the current process.
pub fn current_euid() -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: `geteuid(2)` takes no pointers, has no preconditions, and never fails on Linux.
    unsafe {
        geteuid()
    }
}

/// Install an async-signal-safe handler for `SIGTERM` and `SIGINT` that sets the returned flag.
/// Uses `signal(2)` (glibc/musl delegate to `sigaction(SA_RESTART)`) to avoid hand-rolling
/// arch/libc-specific `struct sigaction` ABI layouts without `libc`.
pub fn install_shutdown_handler() -> &'static AtomicBool {
    #[allow(unsafe_code)]
    // SAFETY: `handle_shutdown_signal` only performs a relaxed atomic store on a static
    // `AtomicBool`, which is async-signal-safe on Linux.
    unsafe {
        let _ = signal(SIGINT, handle_shutdown_signal);
        let _ = signal(SIGTERM, handle_shutdown_signal);
    }
    &SHUTDOWN_FLAG
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_stream_pair_reports_self_credentials() {
        let (a, _b) = UnixStream::pair().expect("create unix stream pair");
        let cred = peer_cred(&a).expect("query SO_PEERCRED");
        assert_eq!(cred.pid, std::process::id());
        assert_eq!(cred.uid, current_euid());
    }
}
