#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

#[cfg(target_arch = "aarch64")]
pub const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(target_arch = "aarch64"))]
pub const O_NOFOLLOW: i32 = 0o400000;

#[cfg(any(target_arch = "mips", target_arch = "mips64"))]
pub const O_NONBLOCK: i32 = 0o200;
#[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
pub const O_NONBLOCK: i32 = 0o40000;
#[cfg(not(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
)))]
pub const O_NONBLOCK: i32 = 0o4000;

const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(5);

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn decode_hex_array<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

pub fn decode_hex_vec(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("invalid hex length".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = decode_hex_nibble(pair[0]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo = decode_hex_nibble(pair[1]).ok_or_else(|| "invalid hex character".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(dir)?
        .sync_all()
}

pub fn unique_tmp_path(target: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut os = target.as_os_str().to_os_string();
    os.push(format!(".tmp.{}.{seq}", std::process::id()));
    PathBuf::from(os)
}

pub fn lock_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

pub fn is_pid_alive(pid: u32) -> bool {
    if pid == std::process::id() || !Path::new("/proc").is_dir() {
        return true;
    }
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Sweeps stale atomic-write temporary files matching `<prefix>*.tmp.<pid>.<seq>`.
/// Skips entries with unparseable PIDs and preserves temp files owned by live processes.
pub fn sweep_stale_tmps(dir: &Path, prefix: &str) -> io::Result<usize> {
    let mut removed = 0usize;
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(prefix) {
            continue;
        }
        let Some((_, tail)) = name_str.rsplit_once(".tmp.") else {
            continue;
        };
        let pid_str = tail.split('.').next().unwrap_or("");
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if is_pid_alive(pid) {
            continue;
        }
        if fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Kernel-enforced advisory exclusive file lock (`flock(2)` via `std::fs::File::try_lock`).
/// The lockfile is opened `0o600` + `O_NOFOLLOW` and never unlinked, eliminating stale-PID
/// unlink races and wall-clock eviction bugs.
pub struct AtomicFileLock {
    _file: File,
}

impl AtomicFileLock {
    pub fn acquire(lock_path: &Path) -> io::Result<Self> {
        let parent = lock_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .custom_flags(O_NOFOLLOW)
            .mode(0o600)
            .open(lock_path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("lock path {} must be a regular file", lock_path.display()),
            ));
        }

        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            ErrorKind::TimedOut,
                            format!("timed out waiting for lock {}", lock_path.display()),
                        ));
                    }
                    thread::sleep(LOCK_POLL_INTERVAL);
                }
                Err(TryLockError::Error(err)) => return Err(err),
            }
        }
    }
}

pub fn atomic_write_bytes(target: &Path, payload: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let tmp = unique_tmp_path(target);
    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(O_NOFOLLOW)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(payload)?;
        file.sync_all()
    })();
    if let Err(err) = write_res.and_then(|()| fs::rename(&tmp, target)) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fsync_dir(parent)
}

pub fn atomic_write_json<T: Serialize>(target: &Path, value: &T) -> io::Result<()> {
    let mut payload =
        serde_json::to_vec_pretty(value).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
    payload.push(b'\n');
    atomic_write_bytes(target, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "alembic-persist-{label}-{}-{}",
                std::process::id(),
                TMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sweep_stale_tmps_preserves_live_and_malformed_and_removes_dead_pid() {
        let tmp = TestDir::new("sweep");
        let live = tmp
            .0
            .join(format!("state.json.tmp.{}.0", std::process::id()));
        let dead = tmp.0.join("state.json.tmp.99999999.0");
        let malformed = tmp.0.join("state.json.tmp.notapid.0");
        let bare = tmp.0.join("state.json.tmp");
        fs::write(&live, b"live").unwrap();
        fs::write(&dead, b"dead").unwrap();
        fs::write(&malformed, b"malformed").unwrap();
        fs::write(&bare, b"bare").unwrap();

        let removed = sweep_stale_tmps(&tmp.0, "state.json").unwrap();
        assert_eq!(removed, 1);
        assert!(live.exists());
        assert!(malformed.exists());
        assert!(bare.exists());
        assert!(!dead.exists());
    }

    #[test]
    fn decode_hex_vec_round_trips_and_rejects_bad_input() {
        assert_eq!(decode_hex_vec("").unwrap(), Vec::<u8>::new());
        assert_eq!(decode_hex_vec("0aFf").unwrap(), vec![0x0a, 0xff]);
        assert!(decode_hex_vec("abc").is_err());
        assert!(decode_hex_vec("zz").is_err());
    }
}
