#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o400000;

use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const VAULT_VERSION: u32 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub type Result<T> = std::result::Result<T, SecretError>;

#[derive(Debug)]
pub enum SecretError {
    InvalidId(String),
    UnsafePath(String),
    NotFound(String),
    Unauthorized(String),
    AuthenticationFailed,
    CorruptVault(String),
    Io(io::Error),
    Codec(serde_json::Error),
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId(id) => write!(f, "invalid identifier: {id:?}"),
            Self::UnsafePath(msg) => write!(f, "unsafe path: {msg}"),
            Self::NotFound(id) => write!(f, "secret not found: {id}"),
            Self::Unauthorized(msg) => write!(f, "unauthorized: {msg}"),
            Self::AuthenticationFailed => write!(f, "secret AEAD authentication failed"),
            Self::CorruptVault(msg) => write!(f, "corrupt vault: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Codec(err) => write!(f, "vault JSON error: {err}"),
        }
    }
}

impl std::error::Error for SecretError {}
impl From<io::Error> for SecretError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<serde_json::Error> for SecretError {
    fn from(e: serde_json::Error) -> Self {
        Self::Codec(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedEntry {
    pub consumer_id: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultCatalog {
    pub version: u32,
    pub entries: BTreeMap<String, SealedEntry>,
}

/// Validates secret/consumer IDs against path traversal and AAD null-delimiter injection.
pub fn validate_id(id: &str) -> Result<()> {
    alembic_gatekeeper::validate_id(id).map_err(|_| SecretError::InvalidId(id.into()))
}

/// Reads an encrypted vault catalog from disk without needing the master key.
pub fn read_catalog(path: impl AsRef<Path>) -> Result<VaultCatalog> {
    let path = path.as_ref();
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(VaultCatalog {
                version: VAULT_VERSION,
                entries: BTreeMap::new(),
            });
        }
        Err(e) if e.raw_os_error() == Some(40) => {
            return Err(SecretError::UnsafePath(
                "vault must be a regular file (symlink rejected)".into(),
            ));
        }
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.file_type().is_file() {
        return Err(SecretError::UnsafePath(
            "vault must be a regular file".into(),
        ));
    }
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;
    let cat: VaultCatalog = serde_json::from_slice(&raw)?;
    if cat.version != VAULT_VERSION {
        return Err(SecretError::CorruptVault(format!(
            "unsupported version {}",
            cat.version
        )));
    }
    for (id, entry) in &cat.entries {
        validate_id(id)?;
        validate_id(&entry.consumer_id)?;
    }
    Ok(cat)
}

/// Checks `/proc/self/mounts` to verify whether `path` resides on a RAM-backed filesystem
/// (`tmpfs` or `ramfs`), preventing accidental plaintext secret writes onto persistent disks.
pub fn is_ram_backed_mount(path: &Path) -> bool {
    let Ok(mounts) = fs::read_to_string("/proc/self/mounts") else {
        return false;
    };
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut best: Option<(usize, &str)> = None;
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let (_dev, Some(mnt), Some(fstype)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let mnt_path = Path::new(mnt);
        if canonical.starts_with(mnt_path) {
            let len = mnt.len();
            if best.is_none_or(|(best_len, _)| len >= best_len) {
                best = Some((len, fstype));
            }
        }
    }
    matches!(best, Some((_, "tmpfs" | "ramfs")))
}

fn is_pid_alive(pid: u32) -> bool {
    pid > 0 && Path::new(&format!("/proc/{pid}")).exists()
}

/// Sweeps and securely wipes any stale ephemeral secret directories matching `prefix`
/// left behind under `ram_root` (e.g., `/dev/shm`) after a hard crash or `SIGKILL`.
/// Skips directories whose leading numeric PID suffix corresponds to a currently live process.
pub fn sweep_stale_ram_dirs(ram_root: &Path, prefix: &str) -> usize {
    let Ok(rd) = fs::read_dir(ram_root) else {
        return 0;
    };
    let mut swept = 0;
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str.strip_prefix(prefix) else {
            continue;
        };
        let pid_part = rest.split('-').next().unwrap_or("");
        if let Ok(pid) = pid_part.parse::<u32>()
            && is_pid_alive(pid)
        {
            continue;
        }
        let dir = entry.path();
        if fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_dir()) {
            if let Ok(files) = fs::read_dir(&dir) {
                for f in files.flatten() {
                    wipe_and_unlink(&f.path(), 0);
                }
            }
            if fs::remove_dir(&dir).is_ok() {
                swept += 1;
            }
        }
    }
    swept
}

/// Authenticated encrypted-at-rest secret vault backed by ChaCha20-Poly1305.
pub struct SecretVault {
    path: PathBuf,
    master_key: Zeroizing<[u8; KEY_LEN]>,
    catalog: VaultCatalog,
}

impl fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVault")
            .field("path", &self.path)
            .field("master_key", &"<redacted>")
            .field("entries", &self.catalog.entries.len())
            .finish()
    }
}

impl SecretVault {
    pub fn generate_key() -> Zeroizing<[u8; KEY_LEN]> {
        let mut raw = Zeroizing::new([0u8; KEY_LEN]);
        raw.copy_from_slice(&ChaCha20Poly1305::generate_key(&mut OsRng));
        raw
    }

    pub fn open(path: impl AsRef<Path>, master_key: Zeroizing<[u8; KEY_LEN]>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let catalog = read_catalog(&path)?;
        Ok(Self {
            path,
            master_key,
            catalog,
        })
    }

    /// Encrypts `plaintext` with a fresh 96-bit nonce and AAD `<secret_id>\0<consumer_id>`.
    pub fn seal(&mut self, secret_id: &str, consumer_id: &str, plaintext: &[u8]) -> Result<()> {
        validate_id(secret_id)?;
        validate_id(consumer_id)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.master_key));
        let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        let aad = [secret_id.as_bytes(), &[0], consumer_id.as_bytes()].concat();
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| SecretError::AuthenticationFailed)?;

        let _lock = VaultLock::acquire(&self.path)?;
        let mut next = read_catalog(&self.path)?;
        next.entries.insert(
            secret_id.into(),
            SealedEntry {
                consumer_id: consumer_id.into(),
                nonce_hex: hex_encode(&nonce),
                ciphertext_hex: hex_encode(&ct),
            },
        );
        persist_atomic(&self.path, &next)?;
        self.catalog = next;
        Ok(())
    }

    pub fn list(&self) -> Vec<(&str, &str)> {
        self.catalog
            .entries
            .iter()
            .map(|(id, e)| (id.as_str(), e.consumer_id.as_str()))
            .collect()
    }

    /// Verifies AEAD tags for one secret or every entry without exposing plaintext.
    pub fn verify(&self, secret_id: Option<&str>) -> Result<usize> {
        let ids: Vec<&str> = match secret_id {
            Some(id) => {
                validate_id(id)?;
                vec![id]
            }
            None => self.catalog.entries.keys().map(String::as_str).collect(),
        };
        for &id in &ids {
            let e = self
                .catalog
                .entries
                .get(id)
                .ok_or_else(|| SecretError::NotFound(id.into()))?;
            self.decrypt_entry(id, &e.consumer_id, e)?;
        }
        Ok(ids.len())
    }

    /// Unseals `secret_id` in RAM strictly for its bound consumer when declared.
    pub fn unseal_for_consumer<S: AsRef<str>>(
        &self,
        secret_id: &str,
        consumer_id: &str,
        declared_secrets: &[S],
    ) -> Result<Zeroizing<Vec<u8>>> {
        validate_id(secret_id)?;
        validate_id(consumer_id)?;
        if !declared_secrets.iter().any(|s| s.as_ref() == secret_id) {
            return Err(SecretError::Unauthorized(format!(
                "'{secret_id}' not in declared_secrets for '{consumer_id}'"
            )));
        }
        let entry = self
            .catalog
            .entries
            .get(secret_id)
            .ok_or_else(|| SecretError::NotFound(secret_id.into()))?;
        if entry.consumer_id != consumer_id {
            return Err(SecretError::Unauthorized(format!(
                "consumer '{consumer_id}' does not match binding for '{secret_id}'"
            )));
        }
        self.decrypt_entry(secret_id, consumer_id, entry)
    }

    /// Unseals and writes `secret_id` (`0o400`) inside `ram_dir`; Drop wipes and removes it.
    pub fn inject_into_ram_dir<S: AsRef<str>>(
        &self,
        ram_dir: impl AsRef<Path>,
        secret_id: &str,
        consumer_id: &str,
        declared_secrets: &[S],
    ) -> Result<InjectedSecretDir> {
        let ram_dir = validate_ram_dir(ram_dir.as_ref())?;
        let plaintext = self.unseal_for_consumer(secret_id, consumer_id, declared_secrets)?;
        write_secrets_into_ram_dir(ram_dir, &[(secret_id, plaintext)])
    }

    /// Unseals and atomically writes all `declared_secrets` (`0o400`, `O_NOFOLLOW`) inside a
    /// single `0o700` `ram_dir`, strictly verifying each secret is bound to `consumer_id`.
    /// On any partial failure, already-written files are immediately zero-wiped & unlinked and
    /// `ram_dir` is removed; on `Drop`, all injected files are zero-wiped & unlinked.
    pub fn inject_many_into_ram_dir<S: AsRef<str>>(
        &self,
        ram_dir: impl AsRef<Path>,
        consumer_id: &str,
        declared_secrets: &[S],
    ) -> Result<InjectedSecretDir> {
        let ram_dir = validate_ram_dir(ram_dir.as_ref())?;
        validate_id(consumer_id)?;
        if declared_secrets.is_empty() {
            return Err(SecretError::InvalidId(
                "declared_secrets must not be empty".into(),
            ));
        }

        // Unseal and authorize every secret before touching the filesystem.
        let mut unsealed = Vec::with_capacity(declared_secrets.len());
        for secret in declared_secrets {
            let secret_id = secret.as_ref();
            let plaintext = self.unseal_for_consumer(secret_id, consumer_id, declared_secrets)?;
            unsealed.push((secret_id, plaintext));
        }
        write_secrets_into_ram_dir(ram_dir, &unsealed)
    }

    fn decrypt_entry(
        &self,
        secret_id: &str,
        consumer_id: &str,
        entry: &SealedEntry,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let nonce = hex_decode(&entry.nonce_hex)?;
        if nonce.len() != NONCE_LEN {
            return Err(SecretError::AuthenticationFailed);
        }
        let ct = hex_decode(&entry.ciphertext_hex)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.master_key));
        let aad = [secret_id.as_bytes(), &[0], consumer_id.as_bytes()].concat();
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| SecretError::AuthenticationFailed)
    }
}

fn validate_ram_dir(ram_dir: &Path) -> Result<&Path> {
    if ram_dir.as_os_str().is_empty()
        || ram_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SecretError::UnsafePath("invalid ram_dir".into()));
    }
    Ok(ram_dir)
}

fn write_secrets_into_ram_dir(
    ram_dir: &Path,
    unsealed: &[(&str, Zeroizing<Vec<u8>>)],
) -> Result<InjectedSecretDir> {
    if matches!(fs::symlink_metadata(ram_dir), Err(ref e) if e.kind() == io::ErrorKind::NotFound) {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(ram_dir)?;
    }
    if !fs::symlink_metadata(ram_dir)?.file_type().is_dir() {
        return Err(SecretError::UnsafePath(
            "ram_dir is not a real directory".into(),
        ));
    }
    fs::set_permissions(ram_dir, Permissions::from_mode(0o700))?;

    // RAII guard ensures any partial failure immediately zero-wipes & unlinks all written files
    // and removes `ram_dir` if empty.
    let mut guard = InjectedSecretDir {
        dir: ram_dir.to_path_buf(),
        secrets: Vec::with_capacity(unsealed.len()),
    };

    for (secret_id, plaintext) in unsealed {
        let secret_path = ram_dir.join(secret_id);
        if secret_path.parent() != Some(ram_dir) {
            return Err(SecretError::UnsafePath("escaped ram_dir boundary".into()));
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(O_NOFOLLOW)
            .mode(0o400)
            .open(&secret_path)?;
        guard.secrets.push((secret_path, plaintext.len()));
        let res = f.write_all(plaintext).and_then(|()| f.sync_all());
        drop(f);
        res?;
    }

    Ok(guard)
}

/// RAII handle for one or more secret files injected into an ephemeral RAM directory.
#[derive(Debug)]
pub struct InjectedSecretDir {
    dir: PathBuf,
    secrets: Vec<(PathBuf, usize)>,
}

impl InjectedSecretDir {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn secret_path(&self) -> &Path {
        self.secrets
            .first()
            .map(|(p, _)| p.as_path())
            .unwrap_or(&self.dir)
    }

    pub fn secret_paths(&self) -> Vec<&Path> {
        self.secrets.iter().map(|(p, _)| p.as_path()).collect()
    }
}

impl Drop for InjectedSecretDir {
    fn drop(&mut self) {
        for (path, len) in &self.secrets {
            wipe_and_unlink(path, *len);
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

pub fn decode_key_bytes(raw: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    if raw.len() == KEY_LEN {
        key.copy_from_slice(raw);
        return Ok(key);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| SecretError::CorruptVault("key must be 32 raw bytes or 64 hex chars".into()))?
        .trim();
    let decoded = Zeroizing::new(hex_decode(text)?);
    if decoded.len() != KEY_LEN {
        return Err(SecretError::CorruptVault(
            "key must decode to 32 bytes".into(),
        ));
    }
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn lock_path_for(vault_path: &Path) -> PathBuf {
    let mut s = vault_path.as_os_str().to_os_string();
    s.push(".lock");
    PathBuf::from(s)
}

fn is_stale_lock(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    if let Ok(raw) = fs::read_to_string(path)
        && let Ok(pid) = raw.trim().parse::<u32>()
    {
        return !is_pid_alive(pid);
    }
    meta.modified()
        .ok()
        .and_then(|m| m.elapsed().ok())
        .is_some_and(|age| age >= Duration::from_secs(2))
}

struct VaultLock {
    path: PathBuf,
    ino: u64,
}

impl VaultLock {
    fn acquire(vault_path: &Path) -> Result<Self> {
        let parent = vault_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let path = lock_path_for(vault_path);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(O_NOFOLLOW)
                .mode(0o600)
                .open(&path)
            {
                Ok(mut f) => {
                    let ino = f.metadata()?.ino();
                    let _ = writeln!(f, "{}", std::process::id());
                    let _ = f.sync_all();
                    return Ok(Self { path, ino });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if is_stale_lock(&path) {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(SecretError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("timed out acquiring vault lock {}", path.display()),
                        )));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(SecretError::Io(e)),
            }
        }
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.ino() == self.ino
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn persist_atomic(path: &Path, catalog: &VaultCatalog) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SecretError::UnsafePath("invalid vault filename".into()))?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));

    let json = serde_json::to_vec_pretty(catalog)?;
    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&json)?;
        f.write_all(b"\n")?;
        f.sync_all()
    })();
    if let Err(err) = write_res.and_then(|()| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn wipe_and_unlink(path: &Path, min_len: usize) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_file()
    {
        let mut rem = usize::try_from(meta.len()).unwrap_or(min_len).max(min_len);
        let _ = fs::set_permissions(path, Permissions::from_mode(0o600));
        if let Ok(mut file) = OpenOptions::new()
            .write(true)
            .custom_flags(O_NOFOLLOW)
            .open(path)
            && file.metadata().is_ok_and(|m| m.file_type().is_file())
        {
            let zeros = [0u8; 4096];
            while rem > 0 {
                let n = rem.min(zeros.len());
                if file.write_all(&zeros[..n]).is_err() {
                    break;
                }
                rem -= n;
            }
            let _ = file.sync_all();
        }
        let _ = fs::remove_file(path);
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err(SecretError::CorruptVault(
            "invalid hex length or encoding".into(),
        ));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| SecretError::CorruptVault("invalid hex character".into()))
        })
        .collect()
}
