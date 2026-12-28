#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::model::{
    ActiveLease, EgressClass, Integrity, OverrideGrant, PipeSpec, SecretSpec, Sensitivity,
    ServiceSpec, SystemSpec, VolumeSpec, WorkspaceReq, decode_hex_array,
};

/// Default filename for persisted host-authoritative policy state.
pub const DEFAULT_POLICY_FILENAME: &str = "host_policy.json";

const MAX_ID_LEN: usize = 64;
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(5);

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Validate an identifier for volumes, secrets, services, pipes, branches, and policy IDs.
///
/// IDs must be 1..=64 ASCII `[A-Za-z0-9._-]`, begin with an ASCII alphanumeric character,
/// and contain no `".."` path-traversal sequence.
pub fn validate_id(id: &str) -> Result<(), String> {
    let bytes = id.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= MAX_ID_LEN
        && bytes[0].is_ascii_alphanumeric()
        && !id.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid id '{id}': must be 1..={MAX_ID_LEN} ASCII [A-Za-z0-9._-], start with alphanumeric, and contain no '..'"
        ))
    }
}

/// Errors produced when validating, mutating, or persisting [`HostPolicy`].
#[derive(Debug)]
pub enum HostPolicyError {
    Io(io::Error),
    Json(serde_json::Error),
    InvalidId { kind: &'static str, detail: String },
    DuplicateId { kind: &'static str, id: String },
    UnknownVolume(String),
    InvalidPubkey(String),
}

impl fmt::Display for HostPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::InvalidId { kind, detail } => write!(f, "invalid {kind} id: {detail}"),
            Self::DuplicateId { kind, id } => write!(f, "duplicate {kind} id '{id}'"),
            Self::UnknownVolume(id) => write!(f, "unknown volume '{id}'"),
            Self::InvalidPubkey(msg) => write!(f, "invalid override pubkey: {msg}"),
        }
    }
}

impl std::error::Error for HostPolicyError {}

impl From<io::Error> for HostPolicyError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for HostPolicyError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

fn check_id(kind: &'static str, id: &str) -> Result<(), HostPolicyError> {
    validate_id(id).map_err(|detail| HostPolicyError::InvalidId { kind, detail })
}

fn is_non_canonical_ed25519_y(bytes: &[u8; 32]) -> bool {
    // Field prime p = 2^255 - 19 in little-endian: [0xed, 0xff, ..., 0xff, 0x7f].
    // Bit 7 of bytes[31] is the x-sign bit; the remaining 255 bits encode y.
    (bytes[31] & 0x7f) == 0x7f && bytes[1..31].iter().all(|&b| b == 0xff) && bytes[0] >= 0xed
}

/// Parse a strict lowercase 64-character hex Ed25519 verifying key.
pub fn parse_pubkey_hex(hex: &str) -> Result<[u8; 32], HostPolicyError> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(HostPolicyError::InvalidPubkey(format!(
            "expected 64 lowercase hex characters, got length {}",
            hex.len()
        )));
    }
    let bytes = decode_hex_array::<32>(hex).ok_or_else(|| {
        HostPolicyError::InvalidPubkey("failed to decode 32-byte hex pubkey".into())
    })?;
    if is_non_canonical_ed25519_y(&bytes) {
        return Err(HostPolicyError::InvalidPubkey(
            "non-canonical Ed25519 verifying key encoding".into(),
        ));
    }
    let vk = VerifyingKey::from_bytes(&bytes).map_err(|e| {
        HostPolicyError::InvalidPubkey(format!("invalid Ed25519 verifying key: {e}"))
    })?;
    if vk.is_weak() {
        return Err(HostPolicyError::InvalidPubkey(
            "weak small-order Ed25519 verifying key rejected".into(),
        ));
    }
    Ok(bytes)
}

fn validate_service(svc: &ServiceSpec) -> Result<(), HostPolicyError> {
    check_id("service", &svc.id)?;
    if let EgressClass::Restricted { policy_id } = &svc.egress {
        check_id("policy", policy_id)?;
    }
    for mount in &svc.mounts {
        check_id("volume", &mount.volume_id)?;
        if let Some(branch_id) = &mount.branch_id {
            check_id("branch", branch_id)?;
        }
    }
    for secret_id in &svc.secrets {
        check_id("secret", secret_id)?;
    }
    Ok(())
}

/// Host-authoritative Layer 1 policy state.
///
/// Mutated exclusively by authenticated operator actions and assembled with untrusted
/// caller-supplied [`WorkspaceReq`] values via [`HostPolicy::assemble_system_spec`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicy {
    #[serde(default)]
    pub volumes: Vec<VolumeSpec>,
    #[serde(default)]
    pub secrets: Vec<SecretSpec>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub pipes: Vec<PipeSpec>,
    #[serde(default)]
    pub allowed_restricted_tainted_policies: Vec<String>,
    #[serde(default)]
    pub trusted_override_pubkeys_hex: Vec<String>,
}

impl HostPolicy {
    /// Single authoritative assembly point for Gatekeeper admission checks.
    ///
    /// Host-owned labels, volume modes, services, pipes, secrets, and opt-in policies always
    /// come from `self`; untrusted callers only supply `workspace` and an optional
    /// cryptographically verified `override_grant`.
    pub fn assemble_system_spec(
        &self,
        workspace: WorkspaceReq,
        active_leases: Vec<ActiveLease>,
        now_epoch_s: u64,
        override_grant: Option<OverrideGrant>,
    ) -> SystemSpec {
        SystemSpec {
            volumes: self.volumes.clone(),
            secrets: self.secrets.clone(),
            services: self.services.clone(),
            pipes: self.pipes.clone(),
            active_leases,
            allowed_restricted_tainted_policies: self.allowed_restricted_tainted_policies.clone(),
            workspace,
            now_epoch_s,
            override_grant,
        }
    }

    /// Decode all configured trusted Ed25519 override verifying keys.
    pub fn trusted_override_pubkeys(&self) -> Result<Vec<[u8; 32]>, HostPolicyError> {
        self.trusted_override_pubkeys_hex
            .iter()
            .map(|hex| parse_pubkey_hex(hex))
            .collect()
    }

    /// Validate all IDs, uniqueness constraints, and trusted override public keys.
    pub fn validate(&self) -> Result<(), HostPolicyError> {
        let mut volume_ids = HashSet::with_capacity(self.volumes.len());
        for vol in &self.volumes {
            check_id("volume", &vol.id)?;
            if !volume_ids.insert(vol.id.as_str()) {
                return Err(HostPolicyError::DuplicateId {
                    kind: "volume",
                    id: vol.id.clone(),
                });
            }
        }

        let mut secret_ids = HashSet::with_capacity(self.secrets.len());
        for sec in &self.secrets {
            check_id("secret", &sec.id)?;
            if !secret_ids.insert(sec.id.as_str()) {
                return Err(HostPolicyError::DuplicateId {
                    kind: "secret",
                    id: sec.id.clone(),
                });
            }
        }

        let mut service_ids = HashSet::with_capacity(self.services.len());
        for svc in &self.services {
            validate_service(svc)?;
            if !service_ids.insert(svc.id.as_str()) {
                return Err(HostPolicyError::DuplicateId {
                    kind: "service",
                    id: svc.id.clone(),
                });
            }
        }

        for pipe in &self.pipes {
            check_id("pipe_from", &pipe.from)?;
            check_id("pipe_to", &pipe.to)?;
        }

        for policy_id in &self.allowed_restricted_tainted_policies {
            check_id("policy", policy_id)?;
        }

        let _ = self.trusted_override_pubkeys()?;
        Ok(())
    }

    /// Insert or replace an authoritative volume definition.
    pub fn upsert_volume(&mut self, volume: VolumeSpec) -> Result<(), HostPolicyError> {
        check_id("volume", &volume.id)?;
        if let Some(existing) = self.volumes.iter_mut().find(|v| v.id == volume.id) {
            *existing = volume;
        } else {
            self.volumes.push(volume);
        }
        Ok(())
    }

    /// Remove an authoritative volume definition if present.
    pub fn remove_volume(&mut self, id: &str) -> Result<(), HostPolicyError> {
        check_id("volume", id)?;
        self.volumes.retain(|v| v.id != id);
        Ok(())
    }

    /// Update the authoritative sensitivity and integrity labels of an existing volume.
    pub fn set_volume_labels(
        &mut self,
        id: &str,
        sensitivity: Sensitivity,
        integrity: Integrity,
    ) -> Result<(), HostPolicyError> {
        check_id("volume", id)?;
        let Some(vol) = self.volumes.iter_mut().find(|v| v.id == id) else {
            return Err(HostPolicyError::UnknownVolume(id.to_owned()));
        };
        vol.sensitivity = sensitivity;
        vol.integrity = integrity;
        Ok(())
    }

    /// Opt a restricted egress policy ID into tainted+sensitive admission.
    pub fn allow_restricted_tainted_policy(
        &mut self,
        policy_id: impl Into<String>,
    ) -> Result<(), HostPolicyError> {
        let policy_id = policy_id.into();
        check_id("policy", &policy_id)?;
        if !self
            .allowed_restricted_tainted_policies
            .contains(&policy_id)
        {
            self.allowed_restricted_tainted_policies.push(policy_id);
        }
        Ok(())
    }

    /// Revoke a restricted egress policy ID from tainted+sensitive admission.
    /// Returns `true` if the policy was present and removed.
    pub fn revoke_restricted_tainted_policy(&mut self, policy_id: &str) -> bool {
        let before = self.allowed_restricted_tainted_policies.len();
        self.allowed_restricted_tainted_policies
            .retain(|p| p != policy_id);
        self.allowed_restricted_tainted_policies.len() != before
    }

    /// Register a trusted lowercase 64-char hex Ed25519 verifying key for override grants.
    pub fn add_trusted_override_pubkey(
        &mut self,
        pubkey_hex: impl Into<String>,
    ) -> Result<(), HostPolicyError> {
        let pubkey_hex = pubkey_hex.into();
        let _ = parse_pubkey_hex(&pubkey_hex)?;
        if !self.trusted_override_pubkeys_hex.contains(&pubkey_hex) {
            self.trusted_override_pubkeys_hex.push(pubkey_hex);
        }
        Ok(())
    }

    /// Insert or replace an authoritative secret declaration.
    pub fn upsert_secret(&mut self, secret: SecretSpec) -> Result<(), HostPolicyError> {
        check_id("secret", &secret.id)?;
        if let Some(existing) = self.secrets.iter_mut().find(|s| s.id == secret.id) {
            *existing = secret;
        } else {
            self.secrets.push(secret);
        }
        Ok(())
    }

    /// Insert or replace an authoritative permanent service declaration.
    pub fn upsert_service(&mut self, service: ServiceSpec) -> Result<(), HostPolicyError> {
        validate_service(&service)?;
        if let Some(existing) = self.services.iter_mut().find(|s| s.id == service.id) {
            *existing = service;
        } else {
            self.services.push(service);
        }
        Ok(())
    }

    /// Declare an inter-box pipe edge (idempotent).
    pub fn add_pipe(&mut self, pipe: PipeSpec) -> Result<(), HostPolicyError> {
        check_id("pipe_from", &pipe.from)?;
        check_id("pipe_to", &pipe.to)?;
        if !self.pipes.contains(&pipe) {
            self.pipes.push(pipe);
        }
        Ok(())
    }
}

/// Crash-safe, PID-locked persistence store for [`HostPolicy`] backed by `host_policy.json`.
#[derive(Debug, Clone)]
pub struct HostPolicyStore {
    path: PathBuf,
}

impl HostPolicyStore {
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
    /// Intended for single-threaded startup before concurrent writers exist.
    pub fn clear_stale_lock(&self) -> Result<(), HostPolicyError> {
        match fs::remove_file(self.lock_path()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(HostPolicyError::Io(e)),
        }
    }

    fn acquire_lock(&self) -> Result<PolicyLock, HostPolicyError> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let lock_path = self.lock_path();
        let deadline = Instant::now() + LOCK_TIMEOUT;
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
                        return Err(HostPolicyError::Io(err));
                    }
                    return Ok(PolicyLock { path: lock_path });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    if is_stale_pid_lock(&lock_path) {
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(HostPolicyError::Io(io::Error::new(
                            ErrorKind::TimedOut,
                            format!(
                                "timed out waiting for host policy lock {}",
                                lock_path.display()
                            ),
                        )));
                    }
                    thread::sleep(LOCK_POLL_INTERVAL);
                }
                Err(e) => return Err(HostPolicyError::Io(e)),
            }
        }
    }

    /// Load and validate `HostPolicy` from disk, returning [`HostPolicy::default()`] if the
    /// backing file does not exist yet. Errors on corrupt JSON or failed validation.
    pub fn load_or_default(&self) -> Result<HostPolicy, HostPolicyError> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(HostPolicy::default()),
            Err(e) => return Err(HostPolicyError::Io(e)),
        };
        let policy: HostPolicy = serde_json::from_str(&raw)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Crash-safe persistence: write unique `.tmp` -> fsync file -> rename -> fsync parent dir.
    fn save_atomic(&self, policy: &HostPolicy) -> Result<(), HostPolicyError> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let mut payload = serde_json::to_vec_pretty(policy)?;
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

    /// Validate and atomically persist `policy` under the PID lockfile.
    pub fn save(&self, policy: &HostPolicy) -> Result<(), HostPolicyError> {
        policy.validate()?;
        let _lock = self.acquire_lock()?;
        self.save_atomic(policy)
    }

    /// Atomically load, mutate, validate, and persist `HostPolicy` under the PID lockfile.
    pub fn update<F>(&self, f: F) -> Result<HostPolicy, HostPolicyError>
    where
        F: FnOnce(&mut HostPolicy) -> Result<(), HostPolicyError>,
    {
        let _lock = self.acquire_lock()?;
        let mut policy = self.load_or_default()?;
        f(&mut policy)?;
        policy.validate()?;
        self.save_atomic(&policy)?;
        Ok(policy)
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

struct PolicyLock {
    path: PathBuf,
}

impl Drop for PolicyLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::process::Command;
    use std::sync::Arc;

    use ed25519_dalek::SigningKey;

    use crate::model::{
        LeaseKind, MountIntent, MountSpec, VolumeMode, sign_override_grant, spec_hash,
    };
    use crate::policy::{DenyReason, admit_workspace_with_keys};

    const TRUSTED_SK: [u8; 32] = [0x11; 32];
    const UNTRUSTED_SK: [u8; 32] = [0x22; 32];

    fn pubkey_hex_for(sk: &[u8; 32]) -> String {
        let vk = SigningKey::from_bytes(sk).verifying_key();
        vk.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn fresh_temp_dir(label: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alembic-host-policy-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn validate_id_accepts_valid_and_rejects_malicious() {
        for valid in ["a", "0", "vol-1", "my.vol_2", &"x".repeat(64)] {
            assert!(validate_id(valid).is_ok(), "should accept '{valid}'");
        }
        for invalid in [
            "",
            &"x".repeat(65),
            ".hidden",
            "-flag",
            "_priv",
            "..",
            "../escape",
            "a/../b",
            "foo..bar",
            "a..",
            "a/b",
            "a\\b",
            "a b",
            "a\0b",
            "a\nb",
            "café",
        ] {
            assert!(validate_id(invalid).is_err(), "should reject '{invalid}'");
        }
    }

    #[test]
    fn parse_pubkey_hex_strict_validation() {
        let valid_hex = pubkey_hex_for(&TRUSTED_SK);
        let decoded = parse_pubkey_hex(&valid_hex).expect("valid Ed25519 pubkey");
        assert_eq!(
            decoded,
            SigningKey::from_bytes(&TRUSTED_SK)
                .verifying_key()
                .to_bytes()
        );

        // Reject uppercase hex
        let upper = valid_hex.to_ascii_uppercase();
        assert!(matches!(
            parse_pubkey_hex(&upper),
            Err(HostPolicyError::InvalidPubkey(_))
        ));

        // Reject short, long, non-hex, weak small-order key, and non-canonical encoding (y >= p)
        for bad in [
            "".to_string(),
            "aa".repeat(31),
            "aa".repeat(33),
            format!("{}zz", "00".repeat(31)),
            "00".repeat(32),
            "ff".repeat(32),
        ] {
            assert!(
                matches!(
                    parse_pubkey_hex(&bad),
                    Err(HostPolicyError::InvalidPubkey(_))
                ),
                "should reject pubkey '{bad}'"
            );
        }
    }

    #[test]
    fn mutators_and_validation_enforce_invariants() {
        let mut policy = HostPolicy::default();
        policy
            .upsert_volume(VolumeSpec {
                id: "notes".into(),
                mode: VolumeMode::Branchable,
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            })
            .unwrap();
        // Upsert replaces in place
        policy
            .upsert_volume(VolumeSpec {
                id: "notes".into(),
                mode: VolumeMode::Exclusive,
                sensitivity: Sensitivity::Public,
                integrity: Integrity::Untrusted,
            })
            .unwrap();
        assert_eq!(policy.volumes.len(), 1);
        assert_eq!(policy.volumes[0].mode, VolumeMode::Exclusive);

        // set_volume_labels updates labels while preserving mode
        policy
            .set_volume_labels("notes", Sensitivity::Sensitive, Integrity::Trusted)
            .unwrap();
        assert_eq!(policy.volumes[0].mode, VolumeMode::Exclusive);
        assert_eq!(policy.volumes[0].sensitivity, Sensitivity::Sensitive);
        assert_eq!(policy.volumes[0].integrity, Integrity::Trusted);

        assert!(matches!(
            policy.set_volume_labels("missing", Sensitivity::Public, Integrity::Trusted),
            Err(HostPolicyError::UnknownVolume(_))
        ));
        assert!(matches!(
            policy.set_volume_labels("../escape", Sensitivity::Public, Integrity::Trusted),
            Err(HostPolicyError::InvalidId { kind: "volume", .. })
        ));

        // Policies allow/revoke idempotence
        policy.allow_restricted_tainted_policy("github-ro").unwrap();
        policy.allow_restricted_tainted_policy("github-ro").unwrap();
        assert_eq!(
            policy.allowed_restricted_tainted_policies,
            vec!["github-ro"]
        );
        assert!(policy.revoke_restricted_tainted_policy("github-ro"));
        assert!(!policy.revoke_restricted_tainted_policy("github-ro"));
        assert!(policy.allowed_restricted_tainted_policies.is_empty());

        // Secrets, services, pipes, pubkeys
        policy
            .upsert_secret(SecretSpec {
                id: "api-key".into(),
            })
            .unwrap();
        policy
            .upsert_secret(SecretSpec {
                id: "api-key".into(),
            })
            .unwrap();
        assert_eq!(policy.secrets.len(), 1);

        policy
            .upsert_service(ServiceSpec {
                id: "proxy".into(),
                integrity: Integrity::Trusted,
                has_ingress: false,
                egress: EgressClass::Restricted {
                    policy_id: "github-ro".into(),
                },
                mounts: vec![MountSpec {
                    volume_id: "notes".into(),
                    intent: MountIntent::Ro,
                    branch_id: None,
                }],
                secrets: vec!["api-key".into()],
            })
            .unwrap();
        assert_eq!(policy.services.len(), 1);

        policy
            .add_pipe(PipeSpec {
                from: "proxy".into(),
                to: "ws-1".into(),
            })
            .unwrap();
        policy
            .add_pipe(PipeSpec {
                from: "proxy".into(),
                to: "ws-1".into(),
            })
            .unwrap();
        assert_eq!(policy.pipes.len(), 1);

        let pk_hex = pubkey_hex_for(&TRUSTED_SK);
        policy.add_trusted_override_pubkey(&pk_hex).unwrap();
        policy.add_trusted_override_pubkey(&pk_hex).unwrap();
        assert_eq!(policy.trusted_override_pubkeys_hex.len(), 1);

        policy.validate().unwrap();
        assert_eq!(policy.trusted_override_pubkeys().unwrap().len(), 1);
    }

    #[test]
    fn validate_rejects_duplicates_and_bad_ids_across_all_fields() {
        let dup_vol = HostPolicy {
            volumes: vec![
                VolumeSpec {
                    id: "v1".into(),
                    mode: VolumeMode::Branchable,
                    sensitivity: Sensitivity::Sensitive,
                    integrity: Integrity::Trusted,
                },
                VolumeSpec {
                    id: "v1".into(),
                    mode: VolumeMode::Exclusive,
                    sensitivity: Sensitivity::Public,
                    integrity: Integrity::Trusted,
                },
            ],
            ..HostPolicy::default()
        };
        assert!(matches!(
            dup_vol.validate(),
            Err(HostPolicyError::DuplicateId { kind: "volume", .. })
        ));

        let dup_sec = HostPolicy {
            secrets: vec![
                SecretSpec { id: "s1".into() },
                SecretSpec { id: "s1".into() },
            ],
            ..HostPolicy::default()
        };
        assert!(matches!(
            dup_sec.validate(),
            Err(HostPolicyError::DuplicateId { kind: "secret", .. })
        ));

        let dup_svc = HostPolicy {
            services: vec![
                ServiceSpec {
                    id: "svc1".into(),
                    integrity: Integrity::Trusted,
                    has_ingress: false,
                    egress: EgressClass::None,
                    mounts: vec![],
                    secrets: vec![],
                },
                ServiceSpec {
                    id: "svc1".into(),
                    integrity: Integrity::Untrusted,
                    has_ingress: false,
                    egress: EgressClass::None,
                    mounts: vec![],
                    secrets: vec![],
                },
            ],
            ..HostPolicy::default()
        };
        assert!(matches!(
            dup_svc.validate(),
            Err(HostPolicyError::DuplicateId {
                kind: "service",
                ..
            })
        ));

        let bad_pipe = HostPolicy {
            pipes: vec![PipeSpec {
                from: "ok".into(),
                to: "../escape".into(),
            }],
            ..HostPolicy::default()
        };
        assert!(matches!(
            bad_pipe.validate(),
            Err(HostPolicyError::InvalidId {
                kind: "pipe_to",
                ..
            })
        ));

        let bad_policy = HostPolicy {
            allowed_restricted_tainted_policies: vec!["..".into()],
            ..HostPolicy::default()
        };
        assert!(matches!(
            bad_policy.validate(),
            Err(HostPolicyError::InvalidId { kind: "policy", .. })
        ));

        let bad_svc_egress = HostPolicy {
            services: vec![ServiceSpec {
                id: "svc1".into(),
                integrity: Integrity::Trusted,
                has_ingress: false,
                egress: EgressClass::Restricted {
                    policy_id: "../evil".into(),
                },
                mounts: vec![],
                secrets: vec![],
            }],
            ..HostPolicy::default()
        };
        assert!(matches!(
            bad_svc_egress.validate(),
            Err(HostPolicyError::InvalidId { kind: "policy", .. })
        ));
    }

    #[test]
    fn redteam_assemble_enforces_host_labels_and_policies_over_untrusted_workspace_req() {
        let mut policy = HostPolicy::default();
        policy
            .upsert_volume(VolumeSpec {
                id: "vault".into(),
                mode: VolumeMode::Branchable,
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            })
            .unwrap();
        policy
            .upsert_volume(VolumeSpec {
                id: "inbox".into(),
                mode: VolumeMode::Branchable,
                sensitivity: Sensitivity::Public,
                integrity: Integrity::Untrusted,
            })
            .unwrap();
        policy
            .upsert_volume(VolumeSpec {
                id: "db".into(),
                mode: VolumeMode::Exclusive,
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            })
            .unwrap();
        policy
            .add_trusted_override_pubkey(pubkey_hex_for(&TRUSTED_SK))
            .unwrap();

        // Red-team 1: Caller claims WorkspaceReq is Trusted, mounts host-owned Untrusted `inbox`
        // + host-owned Sensitive `vault` with unrestricted egress -> host labels force DENY.
        let ws_claim_trusted = WorkspaceReq {
            id: "ai-task-1".into(),
            integrity: Integrity::Trusted,
            egress: EgressClass::Unrestricted,
            mounts: vec![
                MountSpec {
                    volume_id: "inbox".into(),
                    intent: MountIntent::Ro,
                    branch_id: None,
                },
                MountSpec {
                    volume_id: "vault".into(),
                    intent: MountIntent::Ro,
                    branch_id: None,
                },
            ],
            secrets: vec![],
        };
        let keys = policy.trusted_override_pubkeys().unwrap();
        let assembled = policy.assemble_system_spec(ws_claim_trusted.clone(), vec![], 1_000, None);
        let decision = admit_workspace_with_keys(&assembled, &keys);
        assert!(!decision.admitted);
        assert!(
            decision
                .reasons
                .contains(&DenyReason::ExfiltrationUnrestrictedEgress {
                    actor_id: "ai-task-1".into(),
                })
        );

        // Red-team 2: Caller tries to forge an OverrideGrant computed over a spoofed SystemSpec
        // where `vault` was downgraded to Public -> spec_hash mismatch against host-assembled spec!
        let mut spoofed_spec = assembled.clone();
        spoofed_spec.volumes[0].sensitivity = Sensitivity::Public;
        let spoofed_hash = spec_hash(&spoofed_spec);
        let forged_override = sign_override_grant(
            OverrideGrant {
                spec_hash: spoofed_hash,
                target_egress: EgressClass::Unrestricted,
                expires_at: 2_000,
                reason: "spoofed label hash".into(),
                principal: "human".into(),
                signer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
            &TRUSTED_SK,
        );
        let assembled_with_forged = policy.assemble_system_spec(
            ws_claim_trusted.clone(),
            vec![],
            1_000,
            Some(forged_override),
        );
        assert!(!admit_workspace_with_keys(&assembled_with_forged, &keys).admitted);

        // Red-team 3: OverrideGrant signed by untrusted key -> DENIED.
        let true_hash = spec_hash(&assembled);
        let untrusted_override = sign_override_grant(
            OverrideGrant {
                spec_hash: true_hash.clone(),
                target_egress: EgressClass::Unrestricted,
                expires_at: 2_000,
                reason: "untrusted signer".into(),
                principal: "attacker".into(),
                signer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
            &UNTRUSTED_SK,
        );
        let assembled_untrusted = policy.assemble_system_spec(
            ws_claim_trusted.clone(),
            vec![],
            1_000,
            Some(untrusted_override),
        );
        assert!(!admit_workspace_with_keys(&assembled_untrusted, &keys).admitted);

        // Control: OverrideGrant signed by host-trusted key for the host-assembled spec_hash -> ADMITTED.
        let valid_override = sign_override_grant(
            OverrideGrant {
                spec_hash: true_hash,
                target_egress: EgressClass::Unrestricted,
                expires_at: 2_000,
                reason: "approved by operator".into(),
                principal: "adrian".into(),
                signer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
            &TRUSTED_SK,
        );
        let assembled_valid = policy.assemble_system_spec(
            ws_claim_trusted.clone(),
            vec![],
            1_000,
            Some(valid_override.clone()),
        );
        assert!(admit_workspace_with_keys(&assembled_valid, &keys).admitted);

        // Red-team 4: Same valid OverrideGrant rejected when host clock passes expires_at.
        let assembled_expired =
            policy.assemble_system_spec(ws_claim_trusted, vec![], 2_000, Some(valid_override));
        assert!(!admit_workspace_with_keys(&assembled_expired, &keys).admitted);

        // Red-team 5: Restricted egress opt-in controlled exclusively by HostPolicy.
        let ws_restricted = WorkspaceReq {
            id: "ai-task-2".into(),
            integrity: Integrity::Untrusted,
            egress: EgressClass::Restricted {
                policy_id: "docs-ro".into(),
            },
            mounts: vec![MountSpec {
                volume_id: "vault".into(),
                intent: MountIntent::Ro,
                branch_id: None,
            }],
            secrets: vec![],
        };
        let d_before = admit_workspace_with_keys(
            &policy.assemble_system_spec(ws_restricted.clone(), vec![], 1_000, None),
            &keys,
        );
        assert!(!d_before.admitted);

        policy.allow_restricted_tainted_policy("docs-ro").unwrap();
        let d_allowed = admit_workspace_with_keys(
            &policy.assemble_system_spec(ws_restricted.clone(), vec![], 1_000, None),
            &keys,
        );
        assert!(d_allowed.admitted);

        assert!(policy.revoke_restricted_tainted_policy("docs-ro"));
        let d_revoked = admit_workspace_with_keys(
            &policy.assemble_system_spec(ws_restricted, vec![], 1_000, None),
            &keys,
        );
        assert!(!d_revoked.admitted);

        // Red-team 6: Host-owned Exclusive mode and live leases cannot be bypassed by WorkspaceReq.
        let ws_exclusive_branch = WorkspaceReq {
            id: "ai-task-3".into(),
            integrity: Integrity::Trusted,
            egress: EgressClass::None,
            mounts: vec![MountSpec {
                volume_id: "db".into(),
                intent: MountIntent::BranchCommit,
                branch_id: Some("br-1".into()),
            }],
            secrets: vec![],
        };
        let d_mode = admit_workspace_with_keys(
            &policy.assemble_system_spec(ws_exclusive_branch, vec![], 1_000, None),
            &keys,
        );
        assert!(!d_mode.admitted);
        assert!(
            d_mode
                .reasons
                .contains(&DenyReason::BranchCommitOnExclusive {
                    volume_id: "db".into(),
                })
        );

        let ws_maint = WorkspaceReq {
            id: "ai-task-4".into(),
            integrity: Integrity::Trusted,
            egress: EgressClass::None,
            mounts: vec![MountSpec {
                volume_id: "db".into(),
                intent: MountIntent::ExclusiveMaintenance,
                branch_id: None,
            }],
            secrets: vec![],
        };
        let lease = ActiveLease {
            volume_id: "db".into(),
            holder: "pg-svc".into(),
            kind: LeaseKind::Permanent,
            branch_id: None,
        };
        let d_lease = admit_workspace_with_keys(
            &policy.assemble_system_spec(ws_maint, vec![lease], 1_000, None),
            &keys,
        );
        assert!(!d_lease.admitted);
        assert!(
            d_lease
                .reasons
                .contains(&DenyReason::ExclusiveLeaseConflict {
                    volume_id: "db".into(),
                    holder: "pg-svc".into(),
                })
        );

        // Red-team 7: Host-owned service + pipe enforces transitive exfiltration via ingress
        // even when WorkspaceReq itself asks for EgressClass::None.
        policy
            .upsert_service(ServiceSpec {
                id: "gateway".into(),
                integrity: Integrity::Trusted,
                has_ingress: true,
                egress: EgressClass::None,
                mounts: vec![],
                secrets: vec![],
            })
            .unwrap();
        policy
            .add_pipe(PipeSpec {
                from: "ai-task-5".into(),
                to: "gateway".into(),
            })
            .unwrap();
        let ws_piped = WorkspaceReq {
            id: "ai-task-5".into(),
            integrity: Integrity::Untrusted,
            egress: EgressClass::None,
            mounts: vec![MountSpec {
                volume_id: "vault".into(),
                intent: MountIntent::Ro,
                branch_id: None,
            }],
            secrets: vec![],
        };
        let d_pipe = admit_workspace_with_keys(
            &policy.assemble_system_spec(ws_piped, vec![], 1_000, None),
            &keys,
        );
        assert!(!d_pipe.admitted);
        assert!(
            d_pipe
                .reasons
                .contains(&DenyReason::ExfiltrationViaIngress {
                    actor_id: "gateway".into(),
                })
        );
    }

    #[test]
    fn store_atomic_roundtrip_and_default_when_missing() {
        let dir = fresh_temp_dir("roundtrip");
        let policy_path = dir.join("nested").join(DEFAULT_POLICY_FILENAME);
        let store = HostPolicyStore::new(&policy_path);

        // Missing file returns default without creating parent directory
        let empty = store.load_or_default().unwrap();
        assert_eq!(empty, HostPolicy::default());
        assert!(!policy_path.exists());

        let pk_hex = pubkey_hex_for(&TRUSTED_SK);
        let updated = store
            .update(|p| {
                p.upsert_volume(VolumeSpec {
                    id: "notes".into(),
                    mode: VolumeMode::Branchable,
                    sensitivity: Sensitivity::Sensitive,
                    integrity: Integrity::Trusted,
                })?;
                p.allow_restricted_tainted_policy("docs-ro")?;
                p.add_trusted_override_pubkey(&pk_hex)?;
                Ok(())
            })
            .unwrap();

        let reloaded = store.load_or_default().unwrap();
        assert_eq!(reloaded, updated);
        assert_eq!(reloaded.volumes.len(), 1);
        assert_eq!(
            reloaded.allowed_restricted_tainted_policies,
            vec!["docs-ro"]
        );
        assert_eq!(reloaded.trusted_override_pubkeys().unwrap().len(), 1);

        // No leftover .tmp or .lock files
        let entries: Vec<String> = fs::read_dir(policy_path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec![DEFAULT_POLICY_FILENAME]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_recovers_dead_pid_lock_and_clears_stale_lock() {
        let dir = fresh_temp_dir("dead-pid-lock");
        let policy_path = dir.join(DEFAULT_POLICY_FILENAME);
        let store = HostPolicyStore::new(&policy_path);

        // Spawn a short-lived process and reap it so its PID is guaranteed dead.
        let mut child = Command::new("true").spawn().expect("spawn `true`");
        let dead_pid = child.id();
        let status = child.wait().expect("reap child");
        assert!(status.success());

        let lock_path = store.lock_path();
        fs::write(&lock_path, format!("{dead_pid}\n")).unwrap();
        assert!(lock_path.exists());

        // Store detects dead PID in lockfile, removes it, and completes save.
        let mut policy = HostPolicy::default();
        policy
            .upsert_volume(VolumeSpec {
                id: "docs".into(),
                mode: VolumeMode::Branchable,
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            })
            .unwrap();
        store.save(&policy).unwrap();
        assert!(!lock_path.exists());
        assert_eq!(store.load_or_default().unwrap(), policy);

        // clear_stale_lock removes even an unparseable lockfile and is idempotent.
        fs::write(&lock_path, "corrupt-pid\n").unwrap();
        store.clear_stale_lock().unwrap();
        assert!(!lock_path.exists());
        store.clear_stale_lock().unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_rejects_corrupt_json_unknown_fields_and_invalid_persisted_policy() {
        let dir = fresh_temp_dir("corrupt");
        let policy_path = dir.join(DEFAULT_POLICY_FILENAME);
        let store = HostPolicyStore::new(&policy_path);

        // Corrupt JSON
        fs::write(&policy_path, "{ not valid json").unwrap();
        assert!(matches!(
            store.load_or_default(),
            Err(HostPolicyError::Json(_))
        ));

        // Unknown field rejected via deny_unknown_fields
        fs::write(&policy_path, r#"{"volumes":[],"unexpected":true}"#).unwrap();
        assert!(matches!(
            store.load_or_default(),
            Err(HostPolicyError::Json(_))
        ));

        // Path-traversal ID on disk rejected
        fs::write(
            &policy_path,
            r#"{"volumes":[{"id":"../escape","mode":"branchable","sensitivity":"public","integrity":"trusted"}]}"#,
        )
        .unwrap();
        assert!(matches!(
            store.load_or_default(),
            Err(HostPolicyError::InvalidId { kind: "volume", .. })
        ));

        // Empty ID on disk rejected
        fs::write(
            &policy_path,
            r#"{"volumes":[{"id":"","mode":"branchable","sensitivity":"public","integrity":"trusted"}]}"#,
        )
        .unwrap();
        assert!(matches!(
            store.load_or_default(),
            Err(HostPolicyError::InvalidId { kind: "volume", .. })
        ));

        // Invalid hex pubkey on disk rejected
        fs::write(
            &policy_path,
            r#"{"trusted_override_pubkeys_hex":["not-a-pubkey"]}"#,
        )
        .unwrap();
        assert!(matches!(
            store.load_or_default(),
            Err(HostPolicyError::InvalidPubkey(_))
        ));

        // Failed update leaves previously valid file untouched
        let valid = HostPolicy {
            secrets: vec![SecretSpec {
                id: "gh-token".into(),
            }],
            ..HostPolicy::default()
        };
        store.save(&valid).unwrap();
        let failed = store.update(|p| {
            p.volumes.push(VolumeSpec {
                id: "../escape".into(),
                mode: VolumeMode::Branchable,
                sensitivity: Sensitivity::Public,
                integrity: Integrity::Trusted,
            });
            Ok(())
        });
        assert!(matches!(
            failed,
            Err(HostPolicyError::InvalidId { kind: "volume", .. })
        ));
        assert_eq!(store.load_or_default().unwrap(), valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_concurrent_updates_preserve_all_writes() {
        let dir = fresh_temp_dir("concurrent");
        let store = Arc::new(HostPolicyStore::new(dir.join(DEFAULT_POLICY_FILENAME)));
        let mut handles = Vec::new();
        for t in 0..4u32 {
            let store = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                for i in 0..5u32 {
                    let vol_id = format!("vol-{t}-{i}");
                    store
                        .update(|p| {
                            p.upsert_volume(VolumeSpec {
                                id: vol_id,
                                mode: VolumeMode::Branchable,
                                sensitivity: Sensitivity::Sensitive,
                                integrity: Integrity::Trusted,
                            })
                        })
                        .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let final_policy = store.load_or_default().unwrap();
        assert_eq!(final_policy.volumes.len(), 20);
        let _ = fs::remove_dir_all(&dir);
    }
}
