//! Safe Rust helpers for appliance boot configuration, signed A/B slot verification,
//! module discovery, and rootfs switching.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SLOT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use alembic_ab_boot::{
    BootDecision, BootError, BootStore, GenerationMeta, Slot, parse_verifying_key_hex, sha256_file,
    verify_generation_signature,
};

/// Top-level execution mode parsed from `/proc/cmdline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    Headless,
    Demo,
    Shell,
}

/// Parse `/proc/cmdline` strictly. Default (no flag) is `BootMode::Headless` so the
/// appliance never drops into an unauthenticated root shell unless explicitly requested
/// via `alembic.console=1` or `alembic.autorun=shell`.
pub fn parse_boot_mode(cmdline: &str) -> BootMode {
    let mut console_enabled = false;
    for tok in cmdline.split_whitespace() {
        match tok {
            "alembic.autorun=demo" => return BootMode::Demo,
            "alembic.autorun=shell" => return BootMode::Shell,
            "alembic.console=1" => console_enabled = true,
            _ => {}
        }
    }
    if console_enabled {
        BootMode::Shell
    } else {
        BootMode::Headless
    }
}

/// Parse optional `alembic.selftest=<stage>` token from `/proc/cmdline`.
/// Only acted upon when the test-only `/opt/alembic/test-runner` binary is present
/// (never baked into shipping `applianceInitramfs`).
pub fn parse_selftest_stage(cmdline: &str) -> Option<&str> {
    cmdline
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("alembic.selftest="))
        .filter(|s| !s.is_empty())
}

/// Returns true strictly when `/proc/cmdline` explicitly opts into ephemeral RAM state
/// (`alembic.ephemeral_ram=1`) when no persistent `/dev/vda` state disk is attached.
pub fn ephemeral_ram_enabled(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .any(|tok| tok == "alembic.ephemeral_ram=1")
}

/// Read and strictly validate the pinned Ed25519 A/B verifying key hex file (fail closed).
pub fn load_verifying_key(path: &Path) -> Result<[u8; 32], String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read verifying key {}: {e}", path.display()))?;
    parse_verifying_key_hex(raw.trim())
        .map_err(|e| format!("parse verifying key {}: {e}", path.display()))
}

/// Read and strictly parse the immutable pinned `min_security_version` floor (fail closed).
pub fn load_min_security_version(path: &Path) -> Result<u64, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read min_security_version {}: {e}", path.display()))?;
    raw.trim()
        .parse::<u64>()
        .map_err(|e| format!("parse min_security_version {}: {e}", path.display()))
}

/// Remove leftover temporary files from prior crashes/ENOSPC before A/B state writes:
/// `boot_state.json.tmp*`, `host_policy.json.tmp*`, and `slots/{a,b}/.gen.tmp.*`.
pub fn sweep_leftover_tmp_files(state_root: &Path) {
    if let Ok(entries) = fs::read_dir(state_root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "boot_state.json.tmp"
                || name.starts_with("boot_state.json.tmp.")
                || name == "host_policy.json.tmp"
                || name.starts_with("host_policy.json.tmp.")
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    for slot in [Slot::A, Slot::B] {
        let dir = state_root.join("slots").join(slot.as_str());
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(".gen.tmp.") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

/// Read and parse a signed `GenerationMeta` JSON file from disk.
pub fn load_generation_meta(path: &Path) -> Result<GenerationMeta, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read generation metadata {}: {e}", path.display()))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("parse generation metadata {}: {e}", path.display()))
}

/// Path to the executable generation artifact for `slot`: `<state_root>/slots/<a|b>/gen`.
pub fn slot_artifact_path(state_root: &Path, slot: Slot) -> PathBuf {
    state_root.join("slots").join(slot.as_str()).join("gen")
}

/// Crash-safely copy `src` into `dst` with mode `0o755`, fsyncing file and parent dir.
pub fn install_slot_artifact(src: &Path, dst: &Path) -> io::Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let seq = SLOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".gen.tmp.{}.{seq}", std::process::id()));
    let _ = fs::remove_file(&tmp);

    let copy_res = (|| -> io::Result<()> {
        fs::copy(src, &tmp)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        File::open(&tmp)?.sync_all()?;
        fs::rename(&tmp, dst)?;
        Ok(())
    })();
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    OpenOptions::new().read(true).open(parent)?.sync_all()?;
    Ok(())
}

/// Outcome of selecting and cryptographically verifying the active A/B slot generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBoot {
    pub decision: BootDecision,
    pub slot_binary: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotVerifyError {
    Sha256Mismatch {
        slot: Slot,
        expected: String,
        actual: String,
    },
    SignatureInvalid {
        detail: String,
    },
    SecurityVersionDowngrade {
        min: u64,
        got: u64,
    },
    Other(String),
}

impl std::fmt::Display for SlotVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sha256Mismatch {
                slot,
                expected,
                actual,
            } => write!(
                f,
                "slot '{slot}' artifact sha256 mismatch (expected={expected}, actual={actual})"
            ),
            Self::SignatureInvalid { detail } => {
                write!(f, "generation Ed25519 signature invalid: {detail}")
            }
            Self::SecurityVersionDowngrade { min, got } => {
                write!(
                    f,
                    "generation security version downgrade rejected (min={min}, got={got})"
                )
            }
            Self::Other(msg) => f.write_str(msg),
        }
    }
}

fn map_boot_verify_err(context: &str, err: BootError) -> SlotVerifyError {
    match err {
        BootError::InvalidSignature(detail) => SlotVerifyError::SignatureInvalid { detail },
        BootError::SecurityVersionDowngrade { min, got } => {
            SlotVerifyError::SecurityVersionDowngrade { min, got }
        }
        other => SlotVerifyError::Other(format!("{context}: {other}")),
    }
}

fn verify_slot_binary(
    state_root: &Path,
    decision: &BootDecision,
) -> Result<PathBuf, SlotVerifyError> {
    let slot = decision.slot();
    let slot_binary = slot_artifact_path(state_root, slot);
    let expected = &decision.generation().image_sha256;
    let actual = match sha256_file(&slot_binary) {
        Ok(hash) => hash,
        Err(err) => {
            return Err(SlotVerifyError::Sha256Mismatch {
                slot,
                expected: expected.clone(),
                actual: format!("<unreadable: {err}>"),
            });
        }
    };
    if actual != *expected {
        return Err(SlotVerifyError::Sha256Mismatch {
            slot,
            expected: expected.clone(),
            actual,
        });
    }
    Ok(slot_binary)
}

/// Initialize A/B `boot_state.json` on first boot using pre-signed `seed_gen_path` verified
/// against `verifying_key` + `sha256_file(seed_binary)`, select the slot to boot via
/// `BootStore::select_verified_boot_slot` (enforcing Ed25519 signature + monotonic
/// `min_security_version` + immutable `pinned_min_sv` floor), and verify
/// `sha256_file(<slot>/gen) == decision.generation().image_sha256`.
///
/// When `boot_state.json` is missing, fails closed if `slots/b/gen` exists OR if `slots/a/gen`
/// exists with a SHA-256 different from `seed-gen.json`'s `image_sha256`.
///
/// If a `Trial` slot fails signature, `security_version`, or SHA-256 verification, automatically
/// rolls back in-process to the confirmed `active_slot` and re-verifies its Ed25519 signature,
/// `min_security_version`, `pinned_min_sv`, and SHA-256 before booting — failing closed if the
/// confirmed slot fails.
pub fn select_and_verify_slot(
    state_root: &Path,
    boot_store: &BootStore,
    seed_binary: &Path,
    seed_gen_path: &Path,
    verifying_key: &[u8; 32],
    pinned_min_sv: u64,
) -> Result<VerifiedBoot, SlotVerifyError> {
    if !boot_store.path().exists() {
        let slot_b = slot_artifact_path(state_root, Slot::B);
        if slot_b.symlink_metadata().is_ok() {
            return Err(SlotVerifyError::Other(
                "boot_state.json missing while slots/b/gen exists; refusing downgrade to seed"
                    .into(),
            ));
        }

        let seed_gen = load_generation_meta(seed_gen_path).map_err(SlotVerifyError::Other)?;
        verify_generation_signature(&seed_gen, verifying_key)
            .map_err(|e| map_boot_verify_err("verify seed generation signature", e))?;
        if seed_gen.security_version < pinned_min_sv {
            return Err(SlotVerifyError::SecurityVersionDowngrade {
                min: pinned_min_sv,
                got: seed_gen.security_version,
            });
        }

        let actual_seed_sha = sha256_file(seed_binary).map_err(|e| {
            SlotVerifyError::Other(format!("hash seed binary {}: {e}", seed_binary.display()))
        })?;
        if actual_seed_sha != seed_gen.image_sha256 {
            return Err(SlotVerifyError::Sha256Mismatch {
                slot: Slot::A,
                expected: seed_gen.image_sha256,
                actual: actual_seed_sha,
            });
        }

        let slot_a = slot_artifact_path(state_root, Slot::A);
        if slot_a.symlink_metadata().is_ok() {
            let existing_a_sha = sha256_file(&slot_a).map_err(|e| {
                SlotVerifyError::Other(format!(
                    "boot_state.json missing and existing slots/a/gen unreadable: {e}"
                ))
            })?;
            if existing_a_sha != seed_gen.image_sha256 {
                return Err(SlotVerifyError::Other(format!(
                    "boot_state.json missing while slots/a/gen sha256 ({existing_a_sha}) != seed ({}); refusing downgrade to seed",
                    seed_gen.image_sha256
                )));
            }
        } else {
            install_slot_artifact(seed_binary, &slot_a).map_err(|e| {
                SlotVerifyError::Other(format!(
                    "install initial slot a artifact {} -> {}: {e}",
                    seed_binary.display(),
                    slot_a.display()
                ))
            })?;
        }
        let installed_sha = sha256_file(&slot_a)
            .map_err(|e| SlotVerifyError::Other(format!("hash {}: {e}", slot_a.display())))?;
        if installed_sha != seed_gen.image_sha256 {
            return Err(SlotVerifyError::Sha256Mismatch {
                slot: Slot::A,
                expected: seed_gen.image_sha256,
                actual: installed_sha,
            });
        }
        boot_store
            .init(Slot::A, seed_gen)
            .map_err(|e| SlotVerifyError::Other(format!("init boot state: {e}")))?;
    }

    let decision = boot_store
        .select_verified_boot_slot(verifying_key)
        .map_err(|e| map_boot_verify_err("select verified boot slot", e))?;

    if decision.generation().security_version < pinned_min_sv {
        if matches!(decision, BootDecision::Trial { .. }) {
            let rollback_decision = boot_store.rollback_pending().map_err(|e| {
                SlotVerifyError::Other(format!("rollback downgraded trial slot: {e}"))
            })?;
            let state = boot_store
                .load()
                .map_err(|e| SlotVerifyError::Other(format!("reload rolled back state: {e}")))?;
            let active_gen = rollback_decision.generation();
            let effective_min = state.min_security_version.max(pinned_min_sv);
            if active_gen.security_version < effective_min {
                return Err(SlotVerifyError::SecurityVersionDowngrade {
                    min: effective_min,
                    got: active_gen.security_version,
                });
            }
            verify_generation_signature(active_gen, verifying_key)
                .map_err(|e| map_boot_verify_err("verify rolled back active slot signature", e))?;
            let slot_binary = verify_slot_binary(state_root, &rollback_decision)?;
            return Ok(VerifiedBoot {
                decision: rollback_decision,
                slot_binary,
            });
        }
        return Err(SlotVerifyError::SecurityVersionDowngrade {
            min: pinned_min_sv,
            got: decision.generation().security_version,
        });
    }

    match verify_slot_binary(state_root, &decision) {
        Ok(slot_binary) => Ok(VerifiedBoot {
            decision,
            slot_binary,
        }),
        Err(err @ SlotVerifyError::Sha256Mismatch { .. })
            if matches!(decision, BootDecision::Trial { .. }) =>
        {
            eprintln!(
                "alembic-appliance-init: trial slot failed verification ({err}); rolling back in-process to confirmed active slot"
            );
            let rollback_decision = boot_store
                .rollback_pending()
                .map_err(|e| SlotVerifyError::Other(format!("rollback corrupt trial slot: {e}")))?;
            let state = boot_store
                .load()
                .map_err(|e| SlotVerifyError::Other(format!("reload rolled back state: {e}")))?;
            let active_gen = rollback_decision.generation();
            let effective_min = state.min_security_version.max(pinned_min_sv);
            if active_gen.security_version < effective_min {
                return Err(SlotVerifyError::SecurityVersionDowngrade {
                    min: effective_min,
                    got: active_gen.security_version,
                });
            }
            verify_generation_signature(active_gen, verifying_key)
                .map_err(|e| map_boot_verify_err("verify rolled back active slot signature", e))?;
            let slot_binary = verify_slot_binary(state_root, &rollback_decision)?;
            Ok(VerifiedBoot {
                decision: rollback_decision,
                slot_binary,
            })
        }
        Err(err) => Err(err),
    }
}

/// Collect all `*.ko` kernel module paths in `dir`, sorted lexicographically by path.
pub fn collect_sorted_modules(dir: &Path) -> io::Result<Vec<PathBuf>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut mods: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("ko"))
        .collect();
    mods.sort();
    Ok(mods)
}

/// Recursively copy a file, symlink, or directory tree from `src` to `dst`,
/// preserving symlink targets and POSIX permission bits.
pub fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(src)?;
        if dst.symlink_metadata().is_ok() {
            let _ = fs::remove_file(dst);
        }
        symlink(target, dst)?;
    } else if ft.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        fs::set_permissions(dst, meta.permissions())?;
    } else if ft.is_file() {
        fs::copy(src, dst)?;
        fs::set_permissions(dst, meta.permissions())?;
    }
    Ok(())
}

/// Delete entries inside `dir` that reside on `root_dev`, skipping `skip_names`.
/// Used during `switch_root` to reclaim initramfs RAM without crossing into mounted filesystems.
pub fn reclaim_same_dev(dir: &Path, root_dev: u64, skip_names: &[&str]) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(s) = name.to_str()
            && skip_names.contains(&s)
        {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.dev() != root_dev {
            continue;
        }
        if meta.file_type().is_dir() {
            reclaim_same_dev(&path, root_dev, &[]);
            let _ = fs::remove_dir(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Parse an optional `ALEMBIC_BRANCH_QUOTA_BYTES` string into a positive byte ceiling.
pub fn parse_branch_quota_bytes(raw: Option<&str>, default_bytes: u64) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&b| b > 0)
        .unwrap_or(default_bytes)
}

/// Read `ALEMBIC_BRANCH_QUOTA_BYTES` from the environment, falling back to `default_bytes`.
pub fn branch_quota_bytes_from_env(default_bytes: u64) -> u64 {
    let raw = std::env::var("ALEMBIC_BRANCH_QUOTA_BYTES").ok();
    parse_branch_quota_bytes(raw.as_deref(), default_bytes)
}

/// Build the standard `ALEMBIC_*` environment variables for launching `alembic`.
#[cfg(test)]
pub fn appliance_env(state_root: &str, state_driver: &str) -> Vec<(&'static str, String)> {
    appliance_env_with_cgroup_strict(state_root, state_driver, true)
}

/// Build the standard `ALEMBIC_*` environment variables for launching `alembic` with explicit
/// `ALEMBIC_CGROUP_STRICT` control.
pub fn appliance_env_with_cgroup_strict(
    state_root: &str,
    state_driver: &str,
    cgroup_strict: bool,
) -> Vec<(&'static str, String)> {
    let mut env = vec![
        ("PATH", "/bin".to_string()),
        ("ALEMBIC_STATE_ROOT", state_root.to_string()),
        ("ALEMBIC_STATE_DRIVER", state_driver.to_string()),
        ("ALEMBIC_CGROUP_ROOT", "/sys/fs/cgroup/boxes".to_string()),
        (
            "ALEMBIC_CGROUP_STRICT",
            if cgroup_strict { "1" } else { "0" }.to_string(),
        ),
        ("ALEMBIC_BRANCH_QUOTA_BYTES", "67108864".to_string()),
        ("ALEMBIC_KERNEL", "/opt/alembic/bzImage".to_string()),
        (
            "ALEMBIC_INITRAMFS",
            "/opt/alembic/guest-initramfs.cpio.gz".to_string(),
        ),
        (
            "ALEMBIC_FFI_NOTES_SVC",
            "/opt/alembic/ffi-notes-svc".to_string(),
        ),
        (
            "ALEMBIC_FFI_WORKSPACE",
            "/opt/alembic/ffi-workspace-busybox".to_string(),
        ),
        (
            "ALEMBIC_CLOUD_HYPERVISOR",
            "/bin/cloud-hypervisor".to_string(),
        ),
        ("ALEMBIC_VIRTIOFSD", "/bin/virtiofsd".to_string()),
    ];
    if Path::new("/opt/alembic/ffi-sqlite").exists() {
        env.push(("ALEMBIC_FFI_SQLITE", "/opt/alembic/ffi-sqlite".to_string()));
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;
    use alembic_ab_boot::{sign_generation, verifying_key_from_signing_key};
    use std::time::{SystemTime, UNIX_EPOCH};

    const TEST_SK: [u8; 32] = [0x01; 32];
    const WRONG_SK: [u8; 32] = [0x02; 32];

    fn test_vk() -> [u8; 32] {
        verifying_key_from_signing_key(&TEST_SK)
    }

    fn flip_first_hex_char(hex: &str) -> String {
        let mut chars: Vec<char> = hex.chars().collect();
        if let Some(first) = chars.first_mut() {
            *first = if *first == '0' { '1' } else { '0' };
        }
        chars.into_iter().collect()
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "alembic-appliance-init-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_signed_meta(
        path: &Path,
        id: &str,
        version: u64,
        security_version: u64,
        binary: &Path,
        sk: &[u8; 32],
    ) -> GenerationMeta {
        let sha = sha256_file(binary).unwrap();
        let signed = sign_generation(
            &GenerationMeta {
                id: id.into(),
                image_sha256: sha,
                version,
                security_version,
                signature_hex: String::new(),
            },
            sk,
        )
        .unwrap();
        fs::write(path, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();
        signed
    }

    #[test]
    fn parses_boot_mode_and_gates_console_strictly() {
        assert_eq!(parse_boot_mode("console=ttyS0 quiet"), BootMode::Headless);
        assert_eq!(
            parse_boot_mode("console=ttyS0 alembic.autorun=demo-other"),
            BootMode::Headless
        );
        assert_eq!(
            parse_boot_mode("console=ttyS0 alembic.console=0"),
            BootMode::Headless
        );
        assert_eq!(
            parse_boot_mode("console=ttyS0 quiet rdinit=/init alembic.console=1"),
            BootMode::Shell
        );
        assert_eq!(
            parse_boot_mode("console=ttyS0 alembic.autorun=shell"),
            BootMode::Shell
        );
        assert_eq!(
            parse_boot_mode("console=ttyS0 quiet rdinit=/init alembic.autorun=demo"),
            BootMode::Demo
        );
        assert_eq!(
            parse_boot_mode("console=ttyS0 alembic.console=1 alembic.autorun=demo"),
            BootMode::Demo
        );
        assert_eq!(
            parse_boot_mode("console=ttyS0 alembic.autorun=selftest"),
            BootMode::Headless
        );
        assert_eq!(parse_selftest_stage("console=ttyS0 quiet"), None);
        assert_eq!(
            parse_selftest_stage("console=ttyS0 alembic.selftest="),
            None
        );
        assert_eq!(
            parse_selftest_stage("console=ttyS0 alembic.selftest=confirm-trial"),
            Some("confirm-trial")
        );
        assert!(!ephemeral_ram_enabled("console=ttyS0 quiet"));
        assert!(!ephemeral_ram_enabled(
            "console=ttyS0 alembic.ephemeral_ram=0"
        ));
        assert!(ephemeral_ram_enabled(
            "console=ttyS0 alembic.ephemeral_ram=1"
        ));
    }

    #[test]
    fn corrupt_trial_slot_automatically_rolls_back_to_active_slot() {
        let root = temp_dir("trial-corrupt-rollback");
        let vk = test_vk();
        let seed_v1 = root.join("alembic-v1");
        let seed_v2 = root.join("alembic-v2");
        fs::write(&seed_v1, b"#!/bin/sh\necho gen1\n").unwrap();
        fs::write(&seed_v2, b"#!/bin/sh\necho gen2\n").unwrap();
        let seed_meta = root.join("seed-gen.json");
        write_signed_meta(&seed_meta, "gen-1", 1, 5, &seed_v1, &TEST_SK);

        let state_root = root.join("state");
        let boot_store = BootStore::new(state_root.join("boot_state.json"));

        // Boot 1: initialize confirmed Slot A (gen-1, sv=5).
        let boot1 =
            select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &vk, 1).unwrap();
        assert_eq!(boot1.decision.slot(), Slot::A);

        // Stage signed gen-2 into Slot B with 2 tries, then corrupt Slot B binary on disk.
        let slot_b = slot_artifact_path(&state_root, Slot::B);
        install_slot_artifact(&seed_v2, &slot_b).unwrap();
        let gen2 = write_signed_meta(&root.join("gen2.json"), "gen-2", 2, 6, &slot_b, &TEST_SK);
        boot_store.verify_and_stage_update(gen2, 2, &vk).unwrap();
        fs::write(&slot_b, b"corrupted-trial-binary").unwrap();

        // Boot 2: corrupt Trial Slot B must roll back in-process to verified Slot A (gen-1).
        let boot2 =
            select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &vk, 1).unwrap();
        match &boot2.decision {
            BootDecision::RolledBack {
                slot: Slot::A,
                generation,
                failed_slot: Slot::B,
            } if generation.id == "gen-1" => {}
            other => panic!("expected in-process rollback to slot A gen-1, got {other:?}"),
        }
        assert_eq!(boot2.slot_binary, slot_artifact_path(&state_root, Slot::A));

        let persisted = boot_store.load().unwrap();
        assert_eq!(persisted.active_slot, Slot::A);
        assert_eq!(persisted.pending_slot, None);
        assert_eq!(persisted.remaining_tries, 0);
        assert_eq!(persisted.last_rollback_from, Some(Slot::B));

        // If BOTH Trial Slot B and confirmed Active Slot A are corrupt, fail closed on Slot A.
        let gen3 = write_signed_meta(&root.join("gen3.json"), "gen-3", 3, 6, &seed_v2, &TEST_SK);
        boot_store.verify_and_stage_update(gen3, 1, &vk).unwrap();
        fs::write(slot_artifact_path(&state_root, Slot::A), b"corrupt-a").unwrap();
        let err = select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &vk, 1)
            .unwrap_err();
        assert!(matches!(
            err,
            SlotVerifyError::Sha256Mismatch { slot: Slot::A, .. }
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn forged_signature_and_security_version_downgrade_auto_rollback_or_fail_closed() {
        let root = temp_dir("sig-and-sv-rollback");
        let vk = test_vk();
        let seed_v1 = root.join("alembic-v1");
        let seed_v2 = root.join("alembic-v2");
        fs::write(&seed_v1, b"#!/bin/sh\necho gen1\n").unwrap();
        fs::write(&seed_v2, b"#!/bin/sh\necho gen2\n").unwrap();
        let seed_meta = root.join("seed-gen.json");
        write_signed_meta(&seed_meta, "gen-1", 1, 5, &seed_v1, &TEST_SK);

        let state_root = root.join("state");
        let boot_store = BootStore::new(state_root.join("boot_state.json"));

        // First boot with wrong verifying key fails closed with SignatureInvalid.
        let wrong_vk = verifying_key_from_signing_key(&WRONG_SK);
        let bad_seed =
            select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &wrong_vk, 1)
                .unwrap_err();
        assert!(matches!(bad_seed, SlotVerifyError::SignatureInvalid { .. }));
        assert!(!boot_store.path().exists());

        // Legitimate first boot succeeds.
        select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &vk, 1).unwrap();

        // 1. Offline-forged Trial Slot B (signed with WRONG_SK) auto-rolls back to confirmed Slot A.
        let slot_b = slot_artifact_path(&state_root, Slot::B);
        install_slot_artifact(&seed_v2, &slot_b).unwrap();
        let forged_gen = write_signed_meta(
            &root.join("forged.json"),
            "gen-forged",
            2,
            6,
            &slot_b,
            &WRONG_SK,
        );
        boot_store.stage_update(forged_gen, 1).unwrap();
        let rb_forged =
            select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &vk, 1).unwrap();
        assert!(matches!(
            rb_forged.decision,
            BootDecision::RolledBack {
                slot: Slot::A,
                failed_slot: Slot::B,
                ..
            }
        ));

        // 2. Offline security-version downgrade in Trial Slot B (genuinely signed sv=4 < min_sv=5)
        //    auto-rolls back to confirmed Slot A.
        let downgraded_gen = write_signed_meta(
            &root.join("downgraded.json"),
            "gen-old",
            3,
            4,
            &slot_b,
            &TEST_SK,
        );
        let mut tampered_state = boot_store.load().unwrap();
        tampered_state.gen_b = Some(downgraded_gen);
        tampered_state.pending_slot = Some(Slot::B);
        tampered_state.remaining_tries = 1;
        boot_store.save_atomic(&tampered_state).unwrap();

        let rb_sv =
            select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &vk, 1).unwrap();
        assert!(matches!(
            rb_sv.decision,
            BootDecision::RolledBack {
                slot: Slot::A,
                failed_slot: Slot::B,
                ..
            }
        ));

        // 3. Offline signature tamper on confirmed Active Slot A fails closed with SignatureInvalid.
        let mut corrupt_active = boot_store.load().unwrap();
        corrupt_active.gen_a.as_mut().unwrap().signature_hex =
            flip_first_hex_char(&corrupt_active.gen_a.as_ref().unwrap().signature_hex);
        boot_store.save_atomic(&corrupt_active).unwrap();
        let err_sig =
            select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &vk, 1)
                .unwrap_err();
        assert!(matches!(err_sig, SlotVerifyError::SignatureInvalid { .. }));

        // 4. Offline security-version floor violation on confirmed Active Slot A fails closed.
        let mut corrupt_sv = boot_store.load().unwrap();
        let valid_a =
            write_signed_meta(&root.join("a-low.json"), "gen-1", 1, 5, &seed_v1, &TEST_SK);
        corrupt_sv.gen_a = Some(valid_a);
        corrupt_sv.min_security_version = 10;
        boot_store.save_atomic(&corrupt_sv).unwrap();
        let err_sv = select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &vk, 1)
            .unwrap_err();
        assert!(matches!(
            err_sv,
            SlotVerifyError::SecurityVersionDowngrade { min: 10, got: 5 }
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ab_slot_verify_rejects_tampered_binary() {
        let root = temp_dir("tamper");
        let vk = test_vk();
        let seed = root.join("alembic-bin");
        fs::write(&seed, b"#!/bin/sh\necho gen1\n").unwrap();
        let seed_meta = root.join("seed-gen.json");
        write_signed_meta(&seed_meta, "gen-1", 1, 1, &seed, &TEST_SK);

        let state_root = root.join("state");
        let boot_store = BootStore::new(state_root.join("boot_state.json"));

        let boot1 =
            select_and_verify_slot(&state_root, &boot_store, &seed, &seed_meta, &vk, 1).unwrap();
        assert_eq!(boot1.decision.kind_str(), "confirmed");
        assert_eq!(boot1.decision.slot(), Slot::A);
        assert_eq!(boot1.slot_binary, slot_artifact_path(&state_root, Slot::A));
        assert_eq!(
            fs::metadata(&boot1.slot_binary)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        // Tamper with Slot A binary on disk: next boot must fail closed with Sha256Mismatch.
        fs::write(&boot1.slot_binary, b"corrupted").unwrap();
        let err = select_and_verify_slot(&state_root, &boot_store, &seed, &seed_meta, &vk, 1)
            .unwrap_err();
        assert!(matches!(
            err,
            SlotVerifyError::Sha256Mismatch { slot: Slot::A, .. }
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn collects_and_sorts_ko_modules_only() {
        let dir = temp_dir("mods");
        fs::write(dir.join("02-kvm.ko"), b"").unwrap();
        fs::write(dir.join("00-irqbypass.ko"), b"").unwrap();
        fs::write(dir.join("01-readme.txt"), b"").unwrap();
        let mods = collect_sorted_modules(&dir).unwrap();
        let names: Vec<_> = mods
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["00-irqbypass.ko", "02-kvm.ko"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_tree_preserves_files_symlinks_and_permissions() {
        let root = temp_dir("copy-tree");
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::write(src.join("bin/tool"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(src.join("bin/tool"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("bin/tool", src.join("init")).unwrap();

        copy_tree(&src, &dst).unwrap();

        assert_eq!(fs::read(dst.join("bin/tool")).unwrap(), b"#!/bin/sh\n");
        assert_eq!(
            fs::metadata(dst.join("bin/tool"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::read_link(dst.join("init")).unwrap(),
            PathBuf::from("bin/tool")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reclaim_same_dev_deletes_unskipped_entries_only() {
        let root = temp_dir("reclaim");
        fs::create_dir_all(root.join("keep")).unwrap();
        fs::write(root.join("keep/file"), b"ok").unwrap();
        fs::create_dir_all(root.join("drop")).unwrap();
        fs::write(root.join("drop/file"), b"bye").unwrap();
        fs::write(root.join("loose"), b"bye").unwrap();

        let dev = fs::symlink_metadata(&root).unwrap().dev();
        reclaim_same_dev(&root, dev, &["keep"]);

        assert!(root.join("keep/file").exists());
        assert!(!root.join("drop").exists());
        assert!(!root.join("loose").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn appliance_env_includes_cgroup_strict_and_branch_quota() {
        let env = appliance_env("/var/lib/alembic", "btrfs");
        assert!(env.contains(&("ALEMBIC_CGROUP_ROOT", "/sys/fs/cgroup/boxes".to_string())));
        assert!(env.contains(&("ALEMBIC_CGROUP_STRICT", "1".to_string())));
        assert!(env.contains(&("ALEMBIC_BRANCH_QUOTA_BYTES", "67108864".to_string())));

        assert_eq!(parse_branch_quota_bytes(None, 67_108_864), 67_108_864);
        assert_eq!(parse_branch_quota_bytes(Some("0"), 67_108_864), 67_108_864);
        assert_eq!(
            parse_branch_quota_bytes(Some("invalid"), 67_108_864),
            67_108_864
        );
        assert_eq!(
            parse_branch_quota_bytes(Some("4194304"), 67_108_864),
            4_194_304
        );
        let relaxed_env = appliance_env_with_cgroup_strict("/var/lib/alembic", "btrfs", false);
        assert!(relaxed_env.contains(&("ALEMBIC_CGROUP_STRICT", "0".to_string())));
    }

    #[test]
    fn pinned_min_sv_blocks_tampered_boot_state_and_missing_state_guards_downgrade() {
        let root = temp_dir("pinned-min-sv");
        let vk = test_vk();
        let seed_v1 = root.join("alembic-v1");
        let seed_v2 = root.join("alembic-v2");
        fs::write(&seed_v1, b"#!/bin/sh\necho gen1\n").unwrap();
        fs::write(&seed_v2, b"#!/bin/sh\necho gen2\n").unwrap();
        let seed_meta = root.join("seed-gen.json");
        write_signed_meta(&seed_meta, "gen-1", 1, 2, &seed_v1, &TEST_SK);

        // 1. Pinned min_sv floor blocks tampered boot_state.json where min_security_version was lowered.
        let state_root = root.join("state-pinned");
        let boot_store = BootStore::new(state_root.join("boot_state.json"));
        select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &vk, 2).unwrap();
        let mut tampered = boot_store.load().unwrap();
        tampered.min_security_version = 0;
        boot_store.save_atomic(&tampered).unwrap();
        let err = select_and_verify_slot(&state_root, &boot_store, &seed_v1, &seed_meta, &vk, 5)
            .unwrap_err();
        assert!(matches!(
            err,
            SlotVerifyError::SecurityVersionDowngrade { min: 5, got: 2 }
        ));

        // 2. Missing boot_state.json with slots/b/gen present MUST fail closed.
        let state_b = root.join("state-slot-b");
        install_slot_artifact(&seed_v2, &slot_artifact_path(&state_b, Slot::B)).unwrap();
        let store_b = BootStore::new(state_b.join("boot_state.json"));
        let err_b =
            select_and_verify_slot(&state_b, &store_b, &seed_v1, &seed_meta, &vk, 2).unwrap_err();
        assert!(
            matches!(err_b, SlotVerifyError::Other(ref msg) if msg.contains("slots/b/gen")),
            "expected slots/b/gen fail-closed error, got {err_b:?}"
        );

        // 3. Missing boot_state.json with slots/a/gen != seed MUST fail closed.
        let state_a_bad = root.join("state-slot-a-bad");
        install_slot_artifact(&seed_v2, &slot_artifact_path(&state_a_bad, Slot::A)).unwrap();
        let store_a_bad = BootStore::new(state_a_bad.join("boot_state.json"));
        let err_a =
            select_and_verify_slot(&state_a_bad, &store_a_bad, &seed_v1, &seed_meta, &vk, 2)
                .unwrap_err();
        assert!(
            matches!(err_a, SlotVerifyError::Other(ref msg) if msg.contains("slots/a/gen")),
            "expected slots/a/gen mismatch fail-closed error, got {err_a:?}"
        );

        // 4. Missing boot_state.json with slots/a/gen == seed (mid-first-boot power cut) recovers!
        let state_a_ok = root.join("state-slot-a-ok");
        install_slot_artifact(&seed_v1, &slot_artifact_path(&state_a_ok, Slot::A)).unwrap();
        let store_a_ok = BootStore::new(state_a_ok.join("boot_state.json"));
        let recovered =
            select_and_verify_slot(&state_a_ok, &store_a_ok, &seed_v1, &seed_meta, &vk, 2).unwrap();
        assert_eq!(recovered.decision.slot(), Slot::A);
        assert!(store_a_ok.path().exists());

        // 5. load_min_security_version parses valid integers and fails closed on missing/invalid.
        let sv_file = root.join("ab-min-security-version");
        fs::write(&sv_file, "3\n").unwrap();
        assert_eq!(load_min_security_version(&sv_file).unwrap(), 3);
        fs::write(&sv_file, "nope\n").unwrap();
        assert!(load_min_security_version(&sv_file).is_err());
        assert!(load_min_security_version(&root.join("missing")).is_err());

        // 6. sweep_leftover_tmp_files removes crashed temp files while leaving real state intact.
        fs::write(state_a_ok.join("boot_state.json.tmp.123.0"), b"x").unwrap();
        fs::write(state_a_ok.join("host_policy.json.tmp.123.0"), b"x").unwrap();
        fs::write(state_a_ok.join("slots/a/.gen.tmp.123.0"), b"x").unwrap();
        sweep_leftover_tmp_files(&state_a_ok);
        assert!(!state_a_ok.join("boot_state.json.tmp.123.0").exists());
        assert!(!state_a_ok.join("host_policy.json.tmp.123.0").exists());
        assert!(!state_a_ok.join("slots/a/.gen.tmp.123.0").exists());
        assert!(store_a_ok.path().exists());
        assert!(slot_artifact_path(&state_a_ok, Slot::A).exists());

        let _ = fs::remove_dir_all(&root);
    }
}
