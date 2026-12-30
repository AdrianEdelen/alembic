//! Minimal Linux `SO_PEERCRED` wrapper over Unix domain sockets (zero external crate deps).

#![deny(unsafe_code)]

#[cfg(not(target_os = "linux"))]
compile_error!("alembic-control-api peer_cred requires Linux SO_PEERCRED");

use std::ffi::{c_int, c_void};
use std::fs;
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

/// Parse `(uid, primary_gid)` for `user` from `/etc/passwd`-formatted text.
pub fn parse_passwd_user(content: &str, user: &str) -> Result<(u32, u32), String> {
    for line in content.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else { continue };
        if name == user {
            let _pw = fields.next();
            let Some(uid_str) = fields.next() else {
                return Err(format!("malformed /etc/passwd entry for '{user}'"));
            };
            let Some(gid_str) = fields.next() else {
                return Err(format!("malformed /etc/passwd entry for '{user}'"));
            };
            let uid = uid_str
                .parse::<u32>()
                .map_err(|e| format!("invalid UID '{uid_str}' for user '{user}': {e}"))?;
            let gid = gid_str
                .parse::<u32>()
                .map_err(|e| format!("invalid GID '{gid_str}' for user '{user}': {e}"))?;
            return Ok((uid, gid));
        }
    }
    Err(format!("user '{user}' not found in /etc/passwd"))
}

/// Resolve `(uid, primary_gid)` for a Unix username from `/etc/passwd`.
pub fn resolve_user_from_passwd(user: &str) -> Result<(u32, u32), String> {
    let content = fs::read_to_string("/etc/passwd")
        .map_err(|e| format!("read /etc/passwd for user '{user}': {e}"))?;
    parse_passwd_user(&content, user)
}

/// Parse the numeric GID for `group` from `/etc/group`-formatted text.
pub fn parse_group_gid(content: &str, group: &str) -> Result<u32, String> {
    for line in content.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else { continue };
        if name == group {
            let _pw = fields.next();
            let Some(gid_str) = fields.next() else {
                return Err(format!("malformed /etc/group entry for '{group}'"));
            };
            return gid_str
                .parse::<u32>()
                .map_err(|e| format!("invalid GID '{gid_str}' for group '{group}': {e}"));
        }
    }
    Err(format!("group '{group}' not found in /etc/group"))
}

/// Resolve the numeric GID for a Unix group name from `/etc/group`.
pub fn resolve_group_gid_from_etc(group: &str) -> Result<u32, String> {
    let content = fs::read_to_string("/etc/group")
        .map_err(|e| format!("read /etc/group for group '{group}': {e}"))?;
    parse_group_gid(&content, group)
}

/// Parse supplementary GIDs from `/proc/<pid>/status` only if effective UID matches `expected_euid`
/// (defeating PID-reuse races).
pub fn parse_proc_status_groups(content: &str, expected_euid: u32) -> Option<Vec<u32>> {
    let mut euid_ok = false;
    let mut groups = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let euid = rest.split_whitespace().nth(1)?.parse::<u32>().ok()?;
            if euid != expected_euid {
                return None;
            }
            euid_ok = true;
        } else if let Some(rest) = line.strip_prefix("Groups:") {
            let mut list = Vec::new();
            for tok in rest.split_whitespace() {
                if let Ok(g) = tok.parse::<u32>() {
                    list.push(g);
                }
            }
            groups = Some(list);
        }
    }
    if euid_ok { groups } else { None }
}

/// Check static `/etc/passwd` + `/etc/group` membership for `uid` against `allowed_gids`.
pub fn static_uid_in_any_group(
    passwd_content: &str,
    group_content: &str,
    uid: u32,
    allowed_gids: &[u32],
) -> bool {
    let mut username = None;
    for line in passwd_content.lines() {
        let mut fields = line.split(':');
        let (Some(name), Some(_pw), Some(uid_s), Some(gid_s)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if uid_s.parse::<u32>().ok() == Some(uid) {
            if let Ok(pgid) = gid_s.parse::<u32>()
                && allowed_gids.contains(&pgid)
            {
                return true;
            }
            username = Some(name);
            break;
        }
    }
    let Some(user) = username else {
        return false;
    };
    for line in group_content.lines() {
        let mut fields = line.split(':');
        let (Some(_name), Some(_pw), Some(gid_s), Some(members)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Ok(gid) = gid_s.parse::<u32>() else {
            continue;
        };
        if allowed_gids.contains(&gid) && members.split(',').any(|m| m.trim() == user) {
            return true;
        }
    }
    false
}

/// Return `true` if `cred` belongs to any group in `allowed_gids`.
/// Checks `cred.gid` first, then live `/proc/<pid>/status` (verifying effective UID matches
/// `cred.uid` to prevent PID-reuse races), falling back to `/etc/passwd` + `/etc/group` only
/// if `/proc/<pid>/status` cannot be opened (e.g. short-lived peer already exited).
pub fn peer_in_any_group(cred: PeerCred, allowed_gids: &[u32]) -> bool {
    if allowed_gids.is_empty() {
        return false;
    }
    if allowed_gids.contains(&cred.gid) {
        return true;
    }
    let status_path = format!("/proc/{}/status", cred.pid);
    match fs::read_to_string(&status_path) {
        Ok(content) => parse_proc_status_groups(&content, cred.uid)
            .is_some_and(|groups| groups.iter().any(|g| allowed_gids.contains(g))),
        Err(_) => {
            let (Ok(pw), Ok(gr)) = (
                fs::read_to_string("/etc/passwd"),
                fs::read_to_string("/etc/group"),
            ) else {
                return false;
            };
            static_uid_in_any_group(&pw, &gr, cred.uid, allowed_gids)
        }
    }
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
        assert!(peer_in_any_group(cred, &[cred.gid]));
        assert!(!peer_in_any_group(cred, &[]));
    }

    #[test]
    fn passwd_group_and_proc_status_parsers_enforce_exact_matches() {
        let pw = "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/sh\n";
        let gr = "root:x:0:\nalembic:x:990:alice,carol\nother:x:991:bob\n";
        assert_eq!(parse_passwd_user(pw, "alice").unwrap(), (1000, 1000));
        assert!(parse_passwd_user(pw, "missing").is_err());
        assert_eq!(parse_group_gid(gr, "alembic").unwrap(), 990);
        assert!(parse_group_gid(gr, "missing").is_err());

        let status = "Name:\talembicctl\nUid:\t1000\t1000\t1000\t1000\nGroups:\t1000 990 10\n";
        assert_eq!(
            parse_proc_status_groups(status, 1000),
            Some(vec![1000, 990, 10])
        );
        // PID-reuse mismatch must fail closed.
        assert_eq!(parse_proc_status_groups(status, 1001), None);

        assert!(static_uid_in_any_group(pw, gr, 1000, &[990]));
        assert!(static_uid_in_any_group(pw, gr, 1000, &[1000]));
        assert!(!static_uid_in_any_group(pw, gr, 1000, &[991]));
        assert!(!static_uid_in_any_group(pw, gr, 9999, &[990]));
    }
}
