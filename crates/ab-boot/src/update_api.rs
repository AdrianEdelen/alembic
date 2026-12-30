//! Dedicated OS-owned Unix-socket update API for the AlembicOS QEMU prototype.
//!
//! Kept strictly outside `alembic-control-api` / `alembicd` so the workload runtime
//! never holds write access to boot slots or update keys.

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use alembic_gatekeeper::persist::O_NOFOLLOW;
use serde::{Deserialize, Serialize};

use crate::{
    BootError, BootState, BootStore, GenerationMeta, Slot, sha256_file, verify_generation_signature,
};

/// Hard cap on a single newline-delimited JSON-RPC update request frame (64 KiB).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Hard cap on a single update response frame read by `call_unix` (1 MiB).
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_CLIENTS: usize = 8;

static SLOT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum UpdateRequest {
    Status {},
    StageUpgrade {
        generation: String,
        version: u64,
        artifact_sha256: String,
        security_version: u64,
        signature_hex: String,
        artifact_path: String,
    },
    ConfirmBoot {
        slot: Slot,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UpdateResult {
    Status { boot: Box<BootState> },
    StageUpgrade { boot: Box<BootState> },
    ConfirmBoot { boot: Box<BootState> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum UpdateResponse {
    Ok { result: UpdateResult },
    Error { message: String },
}

impl UpdateResponse {
    fn ok(result: UpdateResult) -> Self {
        Self::Ok { result }
    }

    fn err(message: impl Into<String>) -> Self {
        Self::Error {
            message: message.into(),
        }
    }
}

/// Thread-safe server handling signed A/B slot operations on an OS-owned Unix socket.
pub struct UpdateServer {
    store: Mutex<BootStore>,
    slots_root: PathBuf,
    verifying_key: [u8; 32],
}

impl UpdateServer {
    pub fn new(store: BootStore, slots_root: PathBuf, verifying_key: [u8; 32]) -> Self {
        Self {
            store: Mutex::new(store),
            slots_root,
            verifying_key,
        }
    }

    pub fn handle_request(&self, req: UpdateRequest) -> UpdateResponse {
        match req {
            UpdateRequest::Status {} => {
                let Ok(store) = self.store.lock() else {
                    return UpdateResponse::err("update store lock poisoned");
                };
                match store.load() {
                    Ok(boot) => UpdateResponse::ok(UpdateResult::Status {
                        boot: Box::new(boot),
                    }),
                    Err(e) => UpdateResponse::err(e.to_string()),
                }
            }
            UpdateRequest::StageUpgrade {
                generation,
                version,
                artifact_sha256,
                security_version,
                signature_hex,
                artifact_path,
            } => self.handle_stage_upgrade(StageUpgradeArgs {
                generation,
                version,
                artifact_sha256,
                security_version,
                signature_hex,
                artifact_path,
            }),
            UpdateRequest::ConfirmBoot { slot } => {
                let Ok(store) = self.store.lock() else {
                    return UpdateResponse::err("update store lock poisoned");
                };
                match store.confirm_boot(slot) {
                    Ok(boot) => UpdateResponse::ok(UpdateResult::ConfirmBoot {
                        boot: Box::new(boot),
                    }),
                    Err(e) => UpdateResponse::err(e.to_string()),
                }
            }
        }
    }

    pub fn handle_raw_line(&self, line: &[u8]) -> UpdateResponse {
        match serde_json::from_slice::<UpdateRequest>(line) {
            Ok(req) => self.handle_request(req),
            Err(e) => UpdateResponse::err(format!("invalid update request JSON: {e}")),
        }
    }

    fn handle_stage_upgrade(&self, args: StageUpgradeArgs) -> UpdateResponse {
        if !is_lowercase_sha256(&args.artifact_sha256) {
            return UpdateResponse::err("artifact_sha256 must be 64 lowercase hex characters");
        }

        let meta = GenerationMeta {
            id: args.generation,
            image_sha256: args.artifact_sha256.clone(),
            version: args.version,
            security_version: args.security_version,
            signature_hex: args.signature_hex,
        };

        // Verify Ed25519 signature BEFORE inspecting or touching disk.
        if let Err(e) = verify_generation_signature(&meta, &self.verifying_key) {
            return UpdateResponse::err(e.to_string());
        }

        // Validate artifact_path is a regular file (no symlinks) and matches artifact_sha256
        // before acquiring the store lock.
        let src_path = Path::new(&args.artifact_path);
        if let Err(msg) = open_regular_nofollow(src_path) {
            return UpdateResponse::err(msg);
        }
        let actual = match sha256_file(src_path) {
            Ok(digest) => digest,
            Err(e) => return UpdateResponse::err(e.to_string()),
        };
        if actual != args.artifact_sha256 {
            return UpdateResponse::err(format!(
                "artifact sha256 mismatch for {}: expected {}, got {actual}",
                args.artifact_path, args.artifact_sha256
            ));
        }

        let Ok(store) = self.store.lock() else {
            return UpdateResponse::err("update store lock poisoned");
        };
        let current = match store.load() {
            Ok(state) => state,
            Err(e) => return UpdateResponse::err(e.to_string()),
        };

        if !current.is_well_formed() {
            return UpdateResponse::err(
                BootError::MissingGeneration(current.active_slot).to_string(),
            );
        }
        if let Some(pending) = current.pending_slot {
            return UpdateResponse::err(BootError::PendingUpdateActive(pending).to_string());
        }
        if meta.security_version < current.min_security_version {
            return UpdateResponse::err(
                BootError::SecurityVersionDowngrade {
                    min: current.min_security_version,
                    got: meta.security_version,
                }
                .to_string(),
            );
        }
        let current_max_version = [
            current.gen_a.as_ref().map_or(0, |g| g.version),
            current.gen_b.as_ref().map_or(0, |g| g.version),
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        if meta.version <= current_max_version {
            return UpdateResponse::err(format!(
                "upgrade version {} must be greater than current max version {current_max_version}",
                meta.version
            ));
        }

        let target_slot = current.active_slot.other();
        let target_path = slot_artifact_path(&self.slots_root, target_slot);
        if let Err(msg) =
            atomic_install_verified_slot(src_path, &target_path, &args.artifact_sha256)
        {
            return UpdateResponse::err(msg);
        }

        match store.verify_and_stage_update(meta, 1, &self.verifying_key) {
            Ok(next) => UpdateResponse::ok(UpdateResult::StageUpgrade {
                boot: Box::new(next),
            }),
            Err(e) => UpdateResponse::err(e.to_string()),
        }
    }
}

struct StageUpgradeArgs {
    generation: String,
    version: u64,
    artifact_sha256: String,
    security_version: u64,
    signature_hex: String,
    artifact_path: String,
}

fn is_lowercase_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn open_regular_nofollow(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open artifact {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat artifact {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "artifact_path {} must be a regular file",
            path.display()
        ));
    }
    Ok(file)
}

/// Path to the executable generation artifact for `slot`: `<state_root>/slots/<a|b>/gen`.
pub fn slot_artifact_path(state_root: &Path, slot: Slot) -> PathBuf {
    state_root.join("slots").join(slot.as_str()).join("gen")
}

/// Atomically install `src` into `dst` (mode `0o755`), opening `src` with `O_NOFOLLOW`
/// and re-verifying SHA-256 on the written temp file prior to `rename`.
pub fn atomic_install_verified_slot(
    src: &Path,
    dst: &Path,
    expected_sha256: &str,
) -> Result<(), String> {
    let mut reader = open_regular_nofollow(src)?;
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("create slot dir {}: {e}", parent.display()))?;

    let seq = SLOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".gen.tmp.{}.{seq}", std::process::id()));

    let install_res = (|| -> Result<(), String> {
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| format!("create temp slot file {}: {e}", tmp.display()))?;
        io::copy(&mut reader, &mut writer)
            .map_err(|e| format!("copy artifact into {}: {e}", tmp.display()))?;
        writer
            .sync_all()
            .map_err(|e| format!("fsync temp slot file {}: {e}", tmp.display()))?;
        drop(writer);

        let actual = sha256_file(&tmp).map_err(|e| e.to_string())?;
        if actual != expected_sha256 {
            return Err(format!(
                "artifact sha256 mismatch during install: expected {expected_sha256}, got {actual}"
            ));
        }
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod temp slot file {}: {e}", tmp.display()))?;
        fs::rename(&tmp, dst)
            .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), dst.display()))?;
        Ok(())
    })();

    if let Err(err) = install_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("fsync slot dir {}: {e}", parent.display()))?;
    Ok(())
}

enum ReadFrame {
    Eof,
    Line(Vec<u8>),
    TooLarge,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<ReadFrame> {
    let mut buf = Vec::new();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return if buf.is_empty() {
                Ok(ReadFrame::Eof)
            } else {
                Ok(ReadFrame::Line(buf))
            };
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                reader.consume(pos + 1);
                return Ok(ReadFrame::TooLarge);
            }
            buf.extend_from_slice(&chunk[..pos]);
            reader.consume(pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(ReadFrame::Line(buf));
        }
        let n = chunk.len();
        if buf.len() + n > max_bytes {
            reader.consume(n);
            return Ok(ReadFrame::TooLarge);
        }
        buf.extend_from_slice(chunk);
        reader.consume(n);
    }
}

fn write_response<W: Write>(writer: &mut W, resp: &UpdateResponse) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(resp).map_err(io::Error::other)?;
    bytes.push(b'\n');
    writer.write_all(&bytes)?;
    writer.flush()
}

struct ClientGuard(Arc<AtomicUsize>);
impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_client(active: &Arc<AtomicUsize>) -> Option<ClientGuard> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_CLIENTS {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ClientGuard(Arc::clone(active))),
            Err(actual) => cur = actual,
        }
    }
}

/// Bind the OS-owned update Unix socket with owner-only (`0o600`) permissions.
pub fn bind_unix_socket(path: &Path) -> io::Result<UnixListener> {
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Serve OS-update JSON-RPC requests, running `auth_peer` before reading any bytes from a client.
pub fn serve_unix_listener_with_auth<F>(
    listener: UnixListener,
    server: Arc<UpdateServer>,
    auth_peer: F,
) -> io::Result<()>
where
    F: Fn(&UnixStream) -> Result<(), String> + Send + Sync + 'static,
{
    let auth = Arc::new(auth_peer);
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ab-boot update-api: transient accept error: {e}");
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        let Some(guard) = try_acquire_client(&active) else {
            drop(stream);
            continue;
        };
        let srv = Arc::clone(&server);
        let auth_fn = Arc::clone(&auth);
        thread::spawn(move || {
            let _guard = guard;
            let _ = handle_unix_stream(stream, &srv, &*auth_fn);
        });
    }
    Ok(())
}

fn handle_unix_stream<F>(stream: UnixStream, server: &UpdateServer, auth_peer: &F) -> io::Result<()>
where
    F: Fn(&UnixStream) -> Result<(), String> + ?Sized,
{
    let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
    let mut writer = stream.try_clone()?;

    if let Err(msg) = auth_peer(&stream) {
        let _ = write_response(&mut writer, &UpdateResponse::err(msg));
        return Ok(());
    }

    let mut reader = BufReader::new(stream);
    loop {
        match read_bounded_line(&mut reader, MAX_REQUEST_BYTES)? {
            ReadFrame::Eof => break,
            ReadFrame::TooLarge => {
                write_response(
                    &mut writer,
                    &UpdateResponse::err(format!("request exceeds {MAX_REQUEST_BYTES} byte limit")),
                )?;
                break;
            }
            ReadFrame::Line(line) => {
                let resp = server.handle_raw_line(&line);
                write_response(&mut writer, &resp)?;
            }
        }
    }
    Ok(())
}

/// Send a single typed request to the OS-owned update Unix socket.
pub fn call_unix(socket_path: &Path, req: &UpdateRequest) -> io::Result<UpdateResponse> {
    let mut stream = UnixStream::connect(socket_path)?;
    let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
    let mut payload = serde_json::to_vec(req).map_err(io::Error::other)?;
    payload.push(b'\n');
    if let Err(err) = stream.write_all(&payload).and_then(|()| stream.flush())
        && !matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        )
    {
        return Err(err);
    }
    let mut reader = BufReader::new(stream);
    match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
        ReadFrame::Line(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
        ReadFrame::Eof => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "update server closed connection without response",
        )),
        ReadFrame::TooLarge => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("update response exceeds {MAX_RESPONSE_BYTES} byte limit"),
        )),
    }
}
