#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use alembic_gatekeeper::persist::{
    AtomicFileLock, O_NOFOLLOW, atomic_write_json, decode_hex_vec, encode_hex, is_pid_alive,
    lock_path_for,
};

use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const VAULT_VERSION: u32 = 1;
const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;
pub const MAX_SECRET_VALUE_BYTES: usize = 64 * 1024;
pub const DEFAULT_RAM_ROOT: &str = "/run/alembic/secrets-ram";
pub const RAM_DIR_PREFIX: &str = "alembic-sec-";
const ELOOP: i32 = 40;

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
        Err(e) if e.raw_os_error() == Some(ELOOP) => {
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

fn unescape_mount_field(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let Ok(oct) = std::str::from_utf8(&bytes[i + 1..i + 4])
            && let Ok(val) = u8::from_str_radix(oct, 8)
        {
            out.push(val as char);
            i += 4;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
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
        let (_dev, Some(mnt_raw), Some(fstype)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let mnt = unescape_mount_field(mnt_raw);
        let mnt_path = Path::new(&mnt);
        if canonical.starts_with(mnt_path) {
            let len = mnt.len();
            if best.is_none_or(|(best_len, _)| len >= best_len) {
                best = Some((len, fstype));
            }
        }
    }
    matches!(best, Some((_, "tmpfs" | "ramfs")))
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
        let Ok(pid) = pid_part.parse::<u32>() else {
            continue;
        };
        if is_pid_alive(pid) {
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

        let _lock = AtomicFileLock::acquire(&lock_path_for(&self.path))?;
        let mut next = read_catalog(&self.path)?;
        next.entries.insert(
            secret_id.into(),
            SealedEntry {
                consumer_id: consumer_id.into(),
                nonce_hex: hex_encode(&nonce),
                ciphertext_hex: hex_encode(&ct),
            },
        );
        atomic_write_json(&self.path, &next)?;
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

    /// Removes `secret_id` atomically from the vault catalog, returning whether it existed.
    pub fn remove(&mut self, secret_id: &str) -> Result<bool> {
        validate_id(secret_id)?;
        let _lock = AtomicFileLock::acquire(&lock_path_for(&self.path))?;
        let mut next = read_catalog(&self.path)?;
        let removed = next.entries.remove(secret_id).is_some();
        if removed {
            atomic_write_json(&self.path, &next)?;
        }
        self.catalog = next;
        Ok(removed)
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
    if let Some(parent) = ram_dir.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    // Fail closed if `ram_dir` already exists (defeats predictable-dir pre-creation races).
    DirBuilder::new().mode(0o700).create(ram_dir).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            SecretError::UnsafePath(format!(
                "refusing to reuse pre-existing ram_dir {}",
                ram_dir.display()
            ))
        } else {
            e.into()
        }
    })?;
    let meta = fs::symlink_metadata(ram_dir)?;
    if !meta.file_type().is_dir() {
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
    encode_hex(bytes)
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    decode_hex_vec(s).map_err(SecretError::CorruptVault)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "alembic-sec-{name}-{}",
                std::process::id()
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
    fn sweep_stale_ram_dirs_skips_unparseable_and_live_pids() {
        let tmp = TestDir::new("sweep-skip");
        let malformed = tmp.0.join("alembic-sec-notapid-0");
        let live = tmp.0.join(format!("alembic-sec-{}-0", std::process::id()));
        let dead = tmp.0.join("alembic-sec-99999999-0");
        fs::create_dir(&malformed).unwrap();
        fs::create_dir(&live).unwrap();
        fs::create_dir(&dead).unwrap();

        let swept = sweep_stale_ram_dirs(&tmp.0, RAM_DIR_PREFIX);
        assert_eq!(swept, 1);
        assert!(malformed.exists());
        assert!(live.exists());
        assert!(!dead.exists());
    }

    #[test]
    fn remove_deletes_secret_atomically_and_returns_false_when_missing() {
        let tmp = TestDir::new("rm");
        let vault_path = tmp.0.join("vault.json");
        let key = SecretVault::generate_key();
        let mut vault = SecretVault::open(&vault_path, key).unwrap();

        vault.seal("api-key", "agent-1", b"super-secret").unwrap();
        assert_eq!(vault.list(), vec![("api-key", "agent-1")]);
        assert!(vault.remove("api-key").unwrap());
        assert!(vault.list().is_empty());
        assert!(!vault.remove("api-key").unwrap());
        assert!(matches!(
            vault.unseal_for_consumer("api-key", "agent-1", &["api-key"]),
            Err(SecretError::NotFound(_))
        ));
    }
}
