#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Slot {
    type Err = BootError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "a" | "A" => Ok(Self::A),
            "b" | "B" => Ok(Self::B),
            _ => Err(BootError::InvalidSlot(s.to_string())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationMeta {
    pub id: String,
    pub image_sha256: String,
    pub version: u64,
    #[serde(default)]
    pub security_version: u64,
    #[serde(default)]
    pub signature_hex: String,
}

impl GenerationMeta {
    pub fn validate(&self) -> Result<(), BootError> {
        alembic_gatekeeper::validate_id(&self.id).map_err(BootError::InvalidGeneration)?;
        let ok_sha = self.image_sha256.len() == 64
            && self.image_sha256.bytes().all(|b| b.is_ascii_hexdigit());
        if !ok_sha {
            return Err(BootError::InvalidGeneration(
                "image_sha256 must be 64 hex chars".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootState {
    pub active_slot: Slot,
    pub gen_a: Option<GenerationMeta>,
    pub gen_b: Option<GenerationMeta>,
    pub pending_slot: Option<Slot>,
    pub remaining_tries: u8,
    #[serde(default)]
    pub last_rollback_from: Option<Slot>,
    #[serde(default)]
    pub min_security_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BootDecision {
    Confirmed {
        slot: Slot,
        generation: GenerationMeta,
    },
    Trial {
        slot: Slot,
        generation: GenerationMeta,
    },
    RolledBack {
        slot: Slot,
        generation: GenerationMeta,
        failed_slot: Slot,
    },
}

impl BootDecision {
    pub const fn slot(&self) -> Slot {
        match self {
            Self::Confirmed { slot, .. }
            | Self::Trial { slot, .. }
            | Self::RolledBack { slot, .. } => *slot,
        }
    }

    pub const fn generation(&self) -> &GenerationMeta {
        match self {
            Self::Confirmed { generation, .. }
            | Self::Trial { generation, .. }
            | Self::RolledBack { generation, .. } => generation,
        }
    }

    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Confirmed { .. } => "confirmed",
            Self::Trial { .. } => "trial",
            Self::RolledBack { .. } => "rolled_back",
        }
    }
}

#[derive(Debug)]
pub enum BootError {
    Io(io::Error),
    Json(serde_json::Error),
    InvalidSlot(String),
    InvalidGeneration(String),
    ZeroTries,
    MissingGeneration(Slot),
    PendingUpdateActive(Slot),
    WrongConfirmSlot { expected: Option<Slot>, got: Slot },
    MalformedState(String),
    SecurityVersionDowngrade { min: u64, got: u64 },
    InvalidKey(String),
    InvalidSignature(String),
}

impl fmt::Display for BootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::InvalidSlot(s) => write!(f, "invalid slot '{s}' (expected 'a' or 'b')"),
            Self::InvalidGeneration(msg) => write!(f, "invalid generation: {msg}"),
            Self::ZeroTries => write!(f, "tries must be >= 1"),
            Self::MissingGeneration(s) => write!(f, "slot '{s}' has no generation"),
            Self::PendingUpdateActive(s) => write!(f, "update already pending on slot '{s}'"),
            Self::WrongConfirmSlot { expected, got } => {
                write!(f, "cannot confirm '{got}' (pending: {expected:?})")
            }
            Self::MalformedState(msg) => write!(f, "malformed boot state: {msg}"),
            Self::SecurityVersionDowngrade { min, got } => {
                write!(
                    f,
                    "security version downgrade rejected (min: {min}, got: {got})"
                )
            }
            Self::InvalidKey(msg) => write!(f, "invalid ed25519 key: {msg}"),
            Self::InvalidSignature(msg) => write!(f, "invalid generation signature: {msg}"),
        }
    }
}

impl std::error::Error for BootError {}
impl From<io::Error> for BootError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<serde_json::Error> for BootError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

impl BootState {
    pub fn init(slot: Slot, generation: GenerationMeta) -> Result<Self, BootError> {
        generation.validate()?;
        let min_security_version = generation.security_version;
        let (gen_a, gen_b) = match slot {
            Slot::A => (Some(generation), None),
            Slot::B => (None, Some(generation)),
        };
        Ok(Self {
            active_slot: slot,
            gen_a,
            gen_b,
            pending_slot: None,
            remaining_tries: 0,
            last_rollback_from: None,
            min_security_version,
        })
    }

    pub const fn slot_gen(&self, slot: Slot) -> Option<&GenerationMeta> {
        match slot {
            Slot::A => self.gen_a.as_ref(),
            Slot::B => self.gen_b.as_ref(),
        }
    }

    pub const fn is_well_formed(&self) -> bool {
        self.slot_gen(self.active_slot).is_some()
    }

    /// Stage a new generation strictly into the inactive slot without touching `active_slot`.
    pub fn stage_update(&self, new_gen: GenerationMeta, tries: u8) -> Result<Self, BootError> {
        if !self.is_well_formed() {
            return Err(BootError::MissingGeneration(self.active_slot));
        }
        new_gen.validate()?;
        if tries == 0 {
            return Err(BootError::ZeroTries);
        }
        if let Some(pending) = self.pending_slot {
            return Err(BootError::PendingUpdateActive(pending));
        }
        if new_gen.security_version < self.min_security_version {
            return Err(BootError::SecurityVersionDowngrade {
                min: self.min_security_version,
                got: new_gen.security_version,
            });
        }
        let target = self.active_slot.other();
        let mut next = self.clone();
        match target {
            Slot::A => next.gen_a = Some(new_gen),
            Slot::B => next.gen_b = Some(new_gen),
        }
        next.pending_slot = Some(target);
        next.remaining_tries = tries;
        Ok(next)
    }

    /// Verify Ed25519 signature of `new_gen` before staging into the inactive slot.
    pub fn verify_and_stage_update(
        &self,
        new_gen: GenerationMeta,
        tries: u8,
        verifying_key: &[u8; 32],
    ) -> Result<Self, BootError> {
        verify_generation_signature(&new_gen, verifying_key)?;
        self.stage_update(new_gen, tries)
    }

    /// Select the slot to boot, decrementing trial tries or auto-rolling back when exhausted.
    pub fn select_boot_slot(&self) -> Result<(Self, BootDecision), BootError> {
        let active_gen = self
            .slot_gen(self.active_slot)
            .ok_or(BootError::MissingGeneration(self.active_slot))?
            .clone();

        let Some(p) = self.pending_slot else {
            return Ok((
                self.clone(),
                BootDecision::Confirmed {
                    slot: self.active_slot,
                    generation: active_gen,
                },
            ));
        };

        if self.remaining_tries > 0
            && p != self.active_slot
            && let Some(pending_gen) = self.slot_gen(p).cloned()
        {
            let mut next = self.clone();
            next.remaining_tries -= 1;
            return Ok((
                next,
                BootDecision::Trial {
                    slot: p,
                    generation: pending_gen,
                },
            ));
        }

        let mut next = self.clone();
        next.pending_slot = None;
        next.remaining_tries = 0;
        next.last_rollback_from = Some(p);
        Ok((
            next,
            BootDecision::RolledBack {
                slot: self.active_slot,
                generation: active_gen,
                failed_slot: p,
            },
        ))
    }

    /// Select the slot to boot while enforcing Ed25519 signature verification and the monotonic
    /// `min_security_version` floor. If a pending `Trial` generation fails verification or
    /// violates `min_security_version`, automatically rolls back to `active_slot` and verifies
    /// `active_slot` before returning.
    pub fn select_verified_boot_slot(
        &self,
        verifying_key: &[u8; 32],
    ) -> Result<(Self, BootDecision), BootError> {
        let (next, decision) = self.select_boot_slot()?;
        match &decision {
            BootDecision::Trial { generation, .. } => {
                let sv_ok = generation.security_version >= self.min_security_version;
                let sig_ok = verify_generation_signature(generation, verifying_key).is_ok();
                if sv_ok && sig_ok {
                    return Ok((next, decision));
                }
                let (rb_state, rb_decision) = self.rollback_pending()?;
                let active_gen = rb_decision.generation();
                if active_gen.security_version < rb_state.min_security_version {
                    return Err(BootError::SecurityVersionDowngrade {
                        min: rb_state.min_security_version,
                        got: active_gen.security_version,
                    });
                }
                verify_generation_signature(active_gen, verifying_key)?;
                Ok((rb_state, rb_decision))
            }
            BootDecision::Confirmed { generation, .. }
            | BootDecision::RolledBack { generation, .. } => {
                if generation.security_version < next.min_security_version {
                    return Err(BootError::SecurityVersionDowngrade {
                        min: next.min_security_version,
                        got: generation.security_version,
                    });
                }
                verify_generation_signature(generation, verifying_key)?;
                Ok((next, decision))
            }
        }
    }

    /// Confirm a booted trial slot, atomically promoting it to `active_slot`.
    pub fn confirm_boot(&self, booted_slot: Slot) -> Result<Self, BootError> {
        if self.pending_slot != Some(booted_slot) {
            return Err(BootError::WrongConfirmSlot {
                expected: self.pending_slot,
                got: booted_slot,
            });
        }
        let Some(booted_gen) = self.slot_gen(booted_slot) else {
            return Err(BootError::MissingGeneration(booted_slot));
        };
        let next_min_sv = self.min_security_version.max(booted_gen.security_version);
        let mut next = self.clone();
        next.active_slot = booted_slot;
        next.pending_slot = None;
        next.remaining_tries = 0;
        next.min_security_version = next_min_sv;
        Ok(next)
    }

    /// Immediately abort any pending trial update and roll back to the confirmed `active_slot`.
    pub fn rollback_pending(&self) -> Result<(Self, BootDecision), BootError> {
        let active_gen = self
            .slot_gen(self.active_slot)
            .ok_or(BootError::MissingGeneration(self.active_slot))?
            .clone();
        let Some(failed_slot) = self.pending_slot else {
            return Ok((
                self.clone(),
                BootDecision::Confirmed {
                    slot: self.active_slot,
                    generation: active_gen,
                },
            ));
        };
        let mut next = self.clone();
        next.pending_slot = None;
        next.remaining_tries = 0;
        next.last_rollback_from = Some(failed_slot);
        Ok((
            next,
            BootDecision::RolledBack {
                slot: self.active_slot,
                generation: active_gen,
                failed_slot,
            },
        ))
    }
}

pub const GENERATION_SIGNING_DOMAIN: &str = "alembic-ab-gen-v1";

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_array<const N: usize>(hex: &str) -> Option<[u8; N]> {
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

/// Canonical domain-separated signing payload for a `GenerationMeta`.
pub fn generation_signing_message(gen_meta: &GenerationMeta) -> Vec<u8> {
    format!(
        "{GENERATION_SIGNING_DOMAIN}\n{}\n{}\n{}\n{}",
        gen_meta.id, gen_meta.image_sha256, gen_meta.version, gen_meta.security_version
    )
    .into_bytes()
}

/// Parse a 64-char hex Ed25519 verifying (public) key and validate it as a curve point.
pub fn parse_verifying_key_hex(hex: &str) -> Result<[u8; 32], BootError> {
    let bytes = decode_hex_array::<32>(hex)
        .ok_or_else(|| BootError::InvalidKey("verifying key must be 64 hex chars".into()))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| BootError::InvalidKey(format!("invalid verifying key point: {e}")))?;
    Ok(bytes)
}

/// Parse a 64-char hex Ed25519 signing (secret seed) key.
pub fn parse_signing_key_hex(hex: &str) -> Result<[u8; 32], BootError> {
    decode_hex_array::<32>(hex)
        .ok_or_else(|| BootError::InvalidKey("signing key must be 64 hex chars".into()))
}

/// Derive the 32-byte Ed25519 verifying (public) key corresponding to a 32-byte signing seed.
pub fn verifying_key_from_signing_key(signing_key_bytes: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(signing_key_bytes)
        .verifying_key()
        .to_bytes()
}

/// Validate `gen_meta`, sign its canonical payload with `signing_key_bytes`, and return a copy
/// with lowercase 128-char `signature_hex` populated.
pub fn sign_generation(
    gen_meta: &GenerationMeta,
    signing_key_bytes: &[u8; 32],
) -> Result<GenerationMeta, BootError> {
    gen_meta.validate()?;
    let signing_key = SigningKey::from_bytes(signing_key_bytes);
    let msg = generation_signing_message(gen_meta);
    let signature = signing_key.sign(&msg);
    let mut signed = gen_meta.clone();
    signed.signature_hex = encode_hex(&signature.to_bytes());
    Ok(signed)
}

/// Validate `gen_meta` and strictly verify its Ed25519 `signature_hex` against
/// `verifying_key_bytes` (rejecting malleable or small-order signatures).
pub fn verify_generation_signature(
    gen_meta: &GenerationMeta,
    verifying_key_bytes: &[u8; 32],
) -> Result<(), BootError> {
    gen_meta.validate()?;
    if gen_meta.signature_hex.is_empty() {
        return Err(BootError::InvalidSignature("missing signature_hex".into()));
    }
    let sig_bytes = decode_hex_array::<64>(&gen_meta.signature_hex)
        .ok_or_else(|| BootError::InvalidSignature("signature_hex must be 128 hex chars".into()))?;
    let verifying_key = VerifyingKey::from_bytes(verifying_key_bytes)
        .map_err(|e| BootError::InvalidSignature(format!("invalid verifying key: {e}")))?;
    let signature = Signature::from_bytes(&sig_bytes);
    let msg = generation_signing_message(gen_meta);
    verifying_key
        .verify_strict(&msg, &signature)
        .map_err(|e| BootError::InvalidSignature(format!("ed25519 verification failed: {e}")))
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    encode_hex(&Sha256::digest(bytes))
}

pub fn sha256_file(path: &Path) -> Result<String, BootError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(encode_hex(&hasher.finalize()))
}

#[derive(Debug, Clone)]
pub struct BootStore {
    path: PathBuf,
}

impl BootStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn unique_tmp_path(&self) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut os = self.path.as_os_str().to_os_string();
        os.push(format!(".tmp.{}.{seq}", std::process::id()));
        PathBuf::from(os)
    }

    fn lock_path(&self) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    }

    /// Unconditionally remove any leftover `.lock` file from a prior boot/crash.
    /// Intended for single-threaded PID 1 startup before any concurrent writers exist.
    pub fn clear_stale_lock(&self) -> Result<(), BootError> {
        match fs::remove_file(self.lock_path()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(BootError::Io(e)),
        }
    }

    fn acquire_lock(&self) -> Result<BootLock, BootError> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let lock_path = self.lock_path();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    if let Err(err) = f.write_all(format!("{}\n", std::process::id()).as_bytes()) {
                        drop(f);
                        let _ = fs::remove_file(&lock_path);
                        return Err(BootError::Io(err));
                    }
                    return Ok(BootLock { path: lock_path });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    if is_stale_pid_lock(&lock_path) {
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(BootError::Io(io::Error::new(
                            ErrorKind::TimedOut,
                            format!(
                                "timed out waiting for boot state lock {}",
                                lock_path.display()
                            ),
                        )));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(BootError::Io(e)),
            }
        }
    }

    /// Load committed state from `boot_state.json`, ignoring any leftover `.tmp` file.
    pub fn load(&self) -> Result<BootState, BootError> {
        let state: BootState = serde_json::from_str(&fs::read_to_string(&self.path)?)?;
        if !state.is_well_formed() {
            return Err(BootError::MalformedState(format!(
                "active slot '{}' has no generation",
                state.active_slot
            )));
        }
        if let Some(g) = &state.gen_a {
            g.validate()?;
        }
        if let Some(g) = &state.gen_b {
            g.validate()?;
        }
        Ok(state)
    }

    /// Crash-safe persistence: write unique `.tmp` -> fsync file -> rename -> fsync parent dir.
    pub fn save_atomic(&self, state: &BootState) -> Result<(), BootError> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let mut payload = serde_json::to_vec_pretty(state)?;
        payload.push(b'\n');

        let tmp = self.unique_tmp_path();
        let write_res = (|| -> io::Result<()> {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            file.write_all(&payload)?;
            file.sync_all()
        })();
        if let Err(err) = write_res.and_then(|()| fs::rename(&tmp, &self.path)) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        File::open(parent)?.sync_all()?;
        Ok(())
    }

    pub fn init(&self, slot: Slot, generation: GenerationMeta) -> Result<BootState, BootError> {
        let _lock = self.acquire_lock()?;
        let state = BootState::init(slot, generation)?;
        self.save_atomic(&state)?;
        Ok(state)
    }

    pub fn stage_update(&self, new_gen: GenerationMeta, tries: u8) -> Result<BootState, BootError> {
        let _lock = self.acquire_lock()?;
        let next = self.load()?.stage_update(new_gen, tries)?;
        self.save_atomic(&next)?;
        Ok(next)
    }

    pub fn verify_and_stage_update(
        &self,
        new_gen: GenerationMeta,
        tries: u8,
        verifying_key: &[u8; 32],
    ) -> Result<BootState, BootError> {
        verify_generation_signature(&new_gen, verifying_key)?;
        self.stage_update(new_gen, tries)
    }

    pub fn select_boot_slot(&self) -> Result<BootDecision, BootError> {
        let _lock = self.acquire_lock()?;
        let current = self.load()?;
        let (next, decision) = current.select_boot_slot()?;
        if next != current {
            self.save_atomic(&next)?;
        }
        Ok(decision)
    }

    pub fn select_verified_boot_slot(
        &self,
        verifying_key: &[u8; 32],
    ) -> Result<BootDecision, BootError> {
        let _lock = self.acquire_lock()?;
        let current = self.load()?;
        let (next, decision) = current.select_verified_boot_slot(verifying_key)?;
        if next != current {
            self.save_atomic(&next)?;
        }
        Ok(decision)
    }

    pub fn confirm_boot(&self, booted_slot: Slot) -> Result<BootState, BootError> {
        let _lock = self.acquire_lock()?;
        let next = self.load()?.confirm_boot(booted_slot)?;
        self.save_atomic(&next)?;
        Ok(next)
    }

    pub fn rollback_pending(&self) -> Result<BootDecision, BootError> {
        let _lock = self.acquire_lock()?;
        let current = self.load()?;
        let (next, decision) = current.rollback_pending()?;
        if next != current {
            self.save_atomic(&next)?;
        }
        Ok(decision)
    }
}

fn is_stale_pid_lock(lock_path: &Path) -> bool {
    if let Ok(meta) = fs::metadata(lock_path)
        && meta.len() == 0
        && meta
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(2))
    {
        return true;
    }
    if !Path::new("/proc").is_dir() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(lock_path) else {
        return false;
    };
    let Ok(pid) = raw.trim().parse::<u32>() else {
        return false;
    };
    pid > 0 && pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists()
}

struct BootLock {
    path: PathBuf,
}

impl Drop for BootLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
