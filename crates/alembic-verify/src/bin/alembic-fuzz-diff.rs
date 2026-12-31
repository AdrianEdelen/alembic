//! Consolidated off-TCB Lean 4 differential oracle and fuzzing harness.
//!
//! Unifies Gatekeeper fixture/fuzz differential checking, AbBoot state-machine fuzzing,
//! and StateMachine (state-btrfs) fuzzing behind a single binary with one shared `XorShift64`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use alembic_ab_boot::{BootDecision, BootState, GenerationMeta, Slot};
use alembic_gatekeeper::{
    ActiveLease, EgressClass, Integrity, LeaseKind, MountIntent, MountSpec, OverrideGrant,
    PipeSpec, SecretSpec, Sensitivity, ServiceSpec, SessionGrant, SystemSpec,
    VolumeMode as GateVolumeMode, VolumeSpec, WorkspaceReq, admit_workspace_with_keys,
    decode_hex_array, sign_override_grant, spec_hash, verify_override_grant,
};
use serde::Serialize;
use state_btrfs::{
    BranchIntent, DirCopyDriver, Lease, Result as StateResult, StateError, StateManager,
    VolumeMode as StateVolumeMode,
};

const TRUSTED_KEYS_FILENAME: &str = "trusted_override_pubkeys.json";

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn pick(&mut self, n: usize) -> usize {
        (self.next() as usize) % n
    }

    fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

fn ensure_lean_path(lean_script: &Path, modules: &[&str], tmp: &Path) -> Result<String, String> {
    let mut lean_path = env::var("LEAN_PATH").unwrap_or_default();
    let proofs_dir = lean_script
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    for module in modules {
        let olean_name = format!("{module}.olean");
        let has_olean = lean_path
            .split(':')
            .filter(|s| !s.is_empty())
            .any(|dir| Path::new(dir).join(&olean_name).is_file());
        if has_olean {
            continue;
        }

        let module_src = proofs_dir.join(format!("{module}.lean"));
        let out_olean = tmp.join(&olean_name);
        let output = Command::new("lean")
            .env("LEAN_PATH", &lean_path)
            .arg("-DwarningAsError=true")
            .arg(format!("--root={}", proofs_dir.display()))
            .arg("-o")
            .arg(&out_olean)
            .arg(&module_src)
            .output()
            .map_err(|e| {
                format!(
                    "failed to spawn lean to compile {}: {e}",
                    module_src.display()
                )
            })?;
        if !output.status.success() {
            return Err(format!(
                "lean failed compiling {} (exit {:?}): {}",
                module_src.display(),
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let tmp_str = tmp.display().to_string();
        if !lean_path.split(':').any(|d| d == tmp_str) {
            if lean_path.is_empty() {
                lean_path = tmp_str;
            } else {
                lean_path = format!("{tmp_str}:{lean_path}");
            }
        }
    }
    Ok(lean_path)
}

fn run_lean_batch(
    lean_script: &Path,
    flag: &str,
    batch_path: &Path,
    lean_path: &str,
) -> Result<Vec<String>, String> {
    let output = Command::new("lean")
        .env("LEAN_PATH", lean_path)
        .arg("--run")
        .arg(lean_script)
        .arg(flag)
        .arg(batch_path)
        .output()
        .map_err(|e| format!("failed to spawn lean: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "lean exit {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect())
}

// --- 1. Gatekeeper Fixtures & Differential Fuzzing ---

#[derive(Serialize)]
struct OracleBatchEntry<'a> {
    spec: &'a SystemSpec,
    override_sig_valid: bool,
}

fn load_trusted_pubkeys(path: &Path) -> Result<Vec<[u8; 32]>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read trusted keys '{}': {e}", path.display()))?;
    let hex_keys: Vec<String> = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse trusted keys '{}': {e}", path.display()))?;
    let mut keys = Vec::with_capacity(hex_keys.len());
    for (idx, hex) in hex_keys.iter().enumerate() {
        let key = decode_hex_array::<32>(hex).ok_or_else(|| {
            format!(
                "invalid 64-char hex Ed25519 pubkey at index {idx} in '{}'",
                path.display()
            )
        })?;
        keys.push(key);
    }
    Ok(keys)
}

fn collect_json_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
    let mut files = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|e| format!("directory entry error in '{}': {e}", dir.display()))?
            .path();
        if path.file_name().and_then(|s| s.to_str()) == Some(TRUSTED_KEYS_FILENAME) {
            continue;
        }
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            files.push(path);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(format!("no .json fixtures found in '{}'", dir.display()));
    }
    Ok(files)
}

fn expected_verdict_from_name(path: &Path) -> Option<bool> {
    let name = path.file_name()?.to_str()?;
    if name.contains("_admit_") {
        Some(true)
    } else if name.contains("_deny_") {
        Some(false)
    } else {
        None
    }
}

fn run_gatekeeper_fixtures(
    dir: &Path,
    lean_script: &Path,
    trusted_pubkeys: &[[u8; 32]],
) -> ExitCode {
    let files = match collect_json_files(dir) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::from(2);
        }
    };

    let tmp = env::temp_dir().join(format!("alembic-diff-check-{}", std::process::id()));
    if let Err(err) = fs::create_dir_all(&tmp) {
        eprintln!("ERROR creating temp dir: {err}");
        return ExitCode::from(2);
    }

    let lean_path = match ensure_lean_path(lean_script, &["JsonUtil", "Gatekeeper"], &tmp) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("ERROR: {err}");
            let _ = fs::remove_dir_all(&tmp);
            return ExitCode::from(2);
        }
    };

    let mut specs = Vec::with_capacity(files.len());
    let mut sig_valids = Vec::with_capacity(files.len());
    let mut rust_decisions = Vec::with_capacity(files.len());
    let mut parse_errors = 0usize;
    for path in &files {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("<unknown>");
        let raw = match fs::read_to_string(path) {
            Ok(r) => r,
            Err(err) => {
                eprintln!("ERROR reading {name}: {err}");
                parse_errors += 1;
                continue;
            }
        };
        let spec: SystemSpec = match serde_json::from_str(&raw) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("ERROR (rust) parsing {name}: {err}");
                parse_errors += 1;
                continue;
            }
        };
        let sig_valid = spec
            .override_grant
            .as_ref()
            .is_some_and(|g| verify_override_grant(g, trusted_pubkeys));
        rust_decisions.push((
            path.clone(),
            name.to_owned(),
            admit_workspace_with_keys(&spec, trusted_pubkeys),
        ));
        sig_valids.push(sig_valid);
        specs.push(spec);
    }
    if parse_errors > 0 {
        let _ = fs::remove_dir_all(&tmp);
        return ExitCode::from(1);
    }

    let batch_entries: Vec<OracleBatchEntry<'_>> = specs
        .iter()
        .zip(sig_valids.iter().copied())
        .map(|(spec, override_sig_valid)| OracleBatchEntry {
            spec,
            override_sig_valid,
        })
        .collect();
    let batch_path = tmp.join("fixtures_batch.json");
    let batch_json = serde_json::to_string(&batch_entries).expect("serialize fixtures batch");
    if let Err(err) = fs::write(&batch_path, batch_json) {
        eprintln!("ERROR writing batch file: {err}");
        let _ = fs::remove_dir_all(&tmp);
        return ExitCode::from(2);
    }

    let lean_lines = match run_lean_batch(lean_script, "--batch-oracle", &batch_path, &lean_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("ERROR: {err}");
            let _ = fs::remove_dir_all(&tmp);
            return ExitCode::from(1);
        }
    };
    let _ = fs::remove_dir_all(&tmp);

    if lean_lines.len() != rust_decisions.len() {
        eprintln!(
            "ERROR: lean returned {} line(s), expected {}",
            lean_lines.len(),
            rust_decisions.len()
        );
        return ExitCode::from(1);
    }

    let mut mismatches = 0usize;
    for ((path, name, rust_decision), lean_line) in rust_decisions.iter().zip(lean_lines.iter()) {
        let rust_tag = if rust_decision.admitted {
            "ADMIT"
        } else {
            "DENY"
        };
        let expected_line = format!("{rust_tag} spec_hash={}", rust_decision.spec_hash);
        let expected_ok = expected_verdict_from_name(path)
            .map(|exp| exp == rust_decision.admitted)
            .unwrap_or(true);

        if lean_line != &expected_line || !expected_ok {
            eprintln!("DIFF MISMATCH on {name}: rust=({expected_line}) lean=({lean_line})");
            mismatches += 1;
        } else {
            println!("OK {name}: {expected_line}");
        }
    }
    if mismatches == 0 {
        println!(
            "Differential verification passed across {} fixtures (Rust == Lean).",
            files.len()
        );
        ExitCode::SUCCESS
    } else {
        eprintln!("Differential verification failed with {mismatches} mismatch(es).");
        ExitCode::from(1)
    }
}

fn gen_random_spec(
    rng: &mut XorShift64,
    idx: usize,
    trusted_sk: &[u8; 32],
    untrusted_sk: &[u8; 32],
) -> SystemSpec {
    let modes = [GateVolumeMode::Exclusive, GateVolumeMode::Branchable];
    let sens = [Sensitivity::Public, Sensitivity::Sensitive];
    let integ = [Integrity::Trusted, Integrity::Untrusted];
    let intents = [
        MountIntent::Ro,
        MountIntent::ForkDiscard,
        MountIntent::Output,
        MountIntent::BranchCommit,
        MountIntent::ExclusiveMaintenance,
    ];

    let volumes = vec![
        VolumeSpec {
            id: "v0".into(),
            mode: modes[rng.pick(2)],
            sensitivity: sens[rng.pick(2)],
            integrity: integ[rng.pick(2)],
        },
        VolumeSpec {
            id: "v1".into(),
            mode: modes[rng.pick(2)],
            sensitivity: sens[rng.pick(2)],
            integrity: integ[rng.pick(2)],
        },
    ];
    let secrets = vec![SecretSpec { id: "s0".into() }];

    let mk_svc_mounts = |rng: &mut XorShift64| -> Vec<MountSpec> {
        if rng.coin() {
            let intent = intents[rng.pick(intents.len())];
            vec![MountSpec {
                volume_id: format!("v{}", rng.pick(2)),
                intent,
                branch_id: if matches!(
                    intent,
                    MountIntent::BranchCommit | MountIntent::ExclusiveMaintenance
                ) {
                    Some("b-existing".into())
                } else {
                    None
                },
            }]
        } else {
            vec![]
        }
    };

    let svc0_mounts = mk_svc_mounts(rng);
    let svc1_mounts = mk_svc_mounts(rng);
    let services = vec![
        ServiceSpec {
            id: "svc0".into(),
            integrity: integ[rng.pick(2)],
            has_ingress: rng.coin(),
            egress: match rng.pick(3) {
                0 => EgressClass::None,
                1 => EgressClass::Restricted {
                    policy_id: "p-allow".into(),
                },
                _ => EgressClass::Unrestricted,
            },
            mounts: svc0_mounts,
            secrets: if rng.coin() {
                vec!["s0".into()]
            } else {
                vec![]
            },
        },
        ServiceSpec {
            id: "svc1".into(),
            integrity: integ[rng.pick(2)],
            has_ingress: rng.coin(),
            egress: if rng.pick(3) == 0 {
                EgressClass::Unrestricted
            } else {
                EgressClass::None
            },
            mounts: svc1_mounts,
            secrets: vec![],
        },
    ];

    let mut pipes = Vec::new();
    if rng.coin() {
        pipes.push(PipeSpec {
            from: "svc0".into(),
            to: "svc1".into(),
        });
    }
    if rng.coin() {
        pipes.push(PipeSpec {
            from: "svc1".into(),
            to: format!("ws-{idx}"),
        });
    }

    let mut active_leases = Vec::new();
    if rng.coin() {
        let holder = match rng.pick(3) {
            0 => "svc0".into(),
            1 => "svc1".into(),
            _ => format!("ws-{idx}"),
        };
        active_leases.push(ActiveLease {
            volume_id: format!("v{}", rng.pick(2)),
            holder,
            kind: match rng.pick(3) {
                0 => LeaseKind::Permanent,
                1 => LeaseKind::Maint,
                _ => LeaseKind::Branch,
            },
            branch_id: Some("b-existing".into()),
        });
    }

    let ws_intent = intents[rng.pick(intents.len())];
    let ws_egress = match rng.pick(3) {
        0 => EgressClass::None,
        1 => EgressClass::Restricted {
            policy_id: if rng.coin() {
                "p-allow".into()
            } else {
                "p-other".into()
            },
        },
        _ => EgressClass::Unrestricted,
    };

    let mut spec = SystemSpec {
        volumes,
        secrets,
        services,
        pipes,
        active_leases,
        allowed_restricted_tainted_policies: if rng.coin() {
            vec!["p-allow".into()]
        } else {
            vec![]
        },
        workspace: WorkspaceReq {
            id: format!("ws-{idx}"),
            integrity: integ[rng.pick(2)],
            egress: ws_egress,
            mounts: vec![MountSpec {
                volume_id: format!("v{}", rng.pick(2)),
                intent: ws_intent,
                branch_id: if matches!(
                    ws_intent,
                    MountIntent::BranchCommit | MountIntent::ExclusiveMaintenance
                ) {
                    Some(if rng.coin() {
                        "b-existing".into()
                    } else {
                        format!("b-{idx}")
                    })
                } else {
                    None
                },
            }],
            secrets: if rng.coin() {
                vec!["s0".into()]
            } else {
                vec![]
            },
        },
        now_epoch_s: 1_700_000_000,
        override_grant: None,
        session_grant: None,
    };

    if rng.pick(6) == 0 {
        let bad_ids = ["../escape", ".hidden", "-leading", "foo..bar", "a/b"];
        let bad = bad_ids[rng.pick(bad_ids.len())].to_string();
        match rng.pick(8) {
            0 => spec.workspace.id = bad,
            1 => spec.volumes[0].id = bad,
            2 => spec.secrets[0].id = bad,
            3 => spec.services[0].id = bad,
            4 => spec.workspace.mounts[0].branch_id = Some(bad),
            5 => spec.allowed_restricted_tainted_policies.push(bad),
            6 => {
                spec.workspace.egress = EgressClass::Restricted { policy_id: bad };
            }
            _ => {
                if let Some(lease) = spec.active_leases.first_mut() {
                    if rng.coin() {
                        lease.holder = bad;
                    } else {
                        lease.branch_id = Some(bad);
                    }
                } else {
                    spec.workspace.id = bad;
                }
            }
        }
    }

    let ws_egress = spec.workspace.egress.clone();
    if rng.pick(3) == 0 {
        let h = spec_hash(&spec);
        let unsigned = OverrideGrant {
            spec_hash: if rng.coin() { h } else { "0".repeat(64) },
            target_egress: ws_egress,
            expires_at: if rng.coin() {
                1_700_001_000
            } else {
                1_699_999_000
            },
            reason: "fuzz-override".into(),
            principal: "human".into(),
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        };
        let grant = match rng.pick(4) {
            0 => sign_override_grant(unsigned, trusted_sk),
            1 => {
                let mut g = sign_override_grant(unsigned, trusted_sk);
                g.signature_hex = "ff".repeat(64);
                g
            }
            2 => sign_override_grant(unsigned, untrusted_sk),
            _ => unsigned,
        };
        spec.override_grant = Some(grant);
    }

    if rng.pick(5) < 2 {
        let is_worker = rng.coin();
        let allowed_egress_policy = match rng.pick(3) {
            0 => None,
            1 => Some("p-allow".into()),
            _ => Some("p-other".into()),
        };
        let attached_volumes = match rng.pick(3) {
            0 => vec!["v0".into()],
            1 => vec!["v0".into(), "v1".into()],
            _ => vec![],
        };
        let allowed_secrets = if rng.coin() {
            vec!["s0".into()]
        } else {
            vec![]
        };
        let expires_at = if rng.pick(4) == 0 {
            1_699_999_000
        } else {
            1_700_001_000
        };
        spec.session_grant = Some(SessionGrant {
            session_id: format!("sess-{idx}"),
            allowed_egress_policy,
            attached_volumes,
            allowed_secrets,
            is_worker,
            expires_at,
        });
    }
    spec
}

fn run_gatekeeper_fuzz(count: usize, lean_script: &Path) -> ExitCode {
    for bad in [
        r#"{"workspace":{"id":"w","unknown_field":true}}"#,
        r#"{"workspace":{"id":"w","egress":{"kind":"restricted"}}}"#,
        r#"{"workspace":{"id":"w","egress":{"kind":"none","policy_id":"bad"}}}"#,
        r#"not json at all"#,
    ] {
        if serde_json::from_str::<SystemSpec>(bad).is_ok() {
            eprintln!("FAIL: parser accepted malformed spec: {bad}");
            return ExitCode::from(1);
        }
    }

    let tmp = env::temp_dir().join(format!("alembic-fuzz-diff-{}", std::process::id()));
    if let Err(err) = fs::create_dir_all(&tmp) {
        eprintln!("ERROR creating temp dir: {err}");
        return ExitCode::from(2);
    }

    let lean_path = match ensure_lean_path(lean_script, &["JsonUtil", "Gatekeeper"], &tmp) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("ERROR: {err}");
            let _ = fs::remove_dir_all(&tmp);
            return ExitCode::from(2);
        }
    };

    let trusted_sk = [0x42u8; 32];
    let untrusted_sk = [0x99u8; 32];
    let probe = sign_override_grant(
        OverrideGrant {
            spec_hash: String::new(),
            target_egress: EgressClass::None,
            expires_at: 0,
            reason: String::new(),
            principal: String::new(),
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
        &trusted_sk,
    );
    let trusted_pk = decode_hex_array::<32>(&probe.signer_pubkey_hex).expect("valid fuzz pubkey");
    let trusted_pubkeys = [trusted_pk];

    let mut rng = XorShift64(0x5055_5245_4f53_2026);
    let mut specs = Vec::with_capacity(count);
    let mut sig_valids = Vec::with_capacity(count);
    let mut rust_expected = Vec::with_capacity(count);
    let mut admits = 0usize;
    let mut denies = 0usize;
    for i in 0..count {
        let spec = gen_random_spec(&mut rng, i, &trusted_sk, &untrusted_sk);
        let sig_valid = spec
            .override_grant
            .as_ref()
            .is_some_and(|g| verify_override_grant(g, &trusted_pubkeys));
        let decision = admit_workspace_with_keys(&spec, &trusted_pubkeys);
        let tag = if decision.admitted {
            admits += 1;
            "ADMIT"
        } else {
            denies += 1;
            "DENY"
        };
        rust_expected.push(format!("{tag} spec_hash={}", decision.spec_hash));
        sig_valids.push(sig_valid);
        specs.push(spec);
    }

    let batch_entries: Vec<OracleBatchEntry<'_>> = specs
        .iter()
        .zip(sig_valids.iter().copied())
        .map(|(spec, override_sig_valid)| OracleBatchEntry {
            spec,
            override_sig_valid,
        })
        .collect();
    let batch_path = tmp.join("fuzz_batch.json");
    let json = serde_json::to_string(&batch_entries).expect("serialize fuzz batch");
    if let Err(err) = fs::write(&batch_path, json) {
        eprintln!("ERROR writing fuzz batch: {err}");
        let _ = fs::remove_dir_all(&tmp);
        return ExitCode::from(2);
    }

    let lean_lines = match run_lean_batch(lean_script, "--batch-oracle", &batch_path, &lean_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("ERROR: {err}");
            let _ = fs::remove_dir_all(&tmp);
            return ExitCode::from(1);
        }
    };
    let _ = fs::remove_dir_all(&tmp);

    if lean_lines.len() != count {
        eprintln!(
            "ERROR: lean returned {} line(s), expected {count}",
            lean_lines.len()
        );
        return ExitCode::from(1);
    }

    let mut mismatches = 0usize;
    for (i, (rust_line, lean_line)) in rust_expected.iter().zip(lean_lines.iter()).enumerate() {
        if rust_line != lean_line {
            eprintln!("DIFF MISMATCH on fuzz_{i:03}: rust=({rust_line}) lean=({lean_line})");
            mismatches += 1;
        }
    }

    if mismatches == 0 {
        println!(
            "Differential fuzz verification passed across {count} randomized Gatekeeper specs (Rust == Lean; {admits} ADMIT, {denies} DENY)."
        );
        ExitCode::SUCCESS
    } else {
        eprintln!("Differential fuzz verification failed with {mismatches} mismatch(es).");
        ExitCode::from(1)
    }
}

// --- 2. AbBoot Differential Fuzzing ---

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum AbFuzzStep {
    Init {
        slot: Slot,
        generation: GenerationMeta,
    },
    Stage {
        generation: GenerationMeta,
        tries: u8,
    },
    Select,
    Confirm {
        slot: Slot,
    },
    RollbackPending,
}

#[derive(Serialize)]
struct AbFuzzTrace {
    steps: Vec<AbFuzzStep>,
}

fn make_gen(
    rng: &mut XorShift64,
    version: u64,
    security_version: u64,
    allow_invalid: bool,
) -> GenerationMeta {
    if allow_invalid && rng.pick(8) == 0 {
        let valid_sha = "a".repeat(64);
        return match rng.pick(7) {
            0 => GenerationMeta {
                id: "   ".into(),
                image_sha256: valid_sha,
                version,
                security_version,
                signature_hex: String::new(),
            },
            1 => GenerationMeta {
                id: "gen;rm".into(),
                image_sha256: valid_sha,
                version,
                security_version,
                signature_hex: String::new(),
            },
            2 => GenerationMeta {
                id: "../bad".into(),
                image_sha256: valid_sha,
                version,
                security_version,
                signature_hex: String::new(),
            },
            3 => GenerationMeta {
                id: ".dot".into(),
                image_sha256: valid_sha,
                version,
                security_version,
                signature_hex: String::new(),
            },
            4 => GenerationMeta {
                id: "a".repeat(65),
                image_sha256: valid_sha,
                version,
                security_version,
                signature_hex: String::new(),
            },
            5 => GenerationMeta {
                id: "gen..bad".into(),
                image_sha256: valid_sha,
                version,
                security_version,
                signature_hex: String::new(),
            },
            _ => GenerationMeta {
                id: format!("gen-{version}"),
                image_sha256: "not-a-sha".into(),
                version,
                security_version,
                signature_hex: String::new(),
            },
        };
    }
    let hex_chars = b"0123456789abcdef";
    let digit = hex_chars[rng.pick(hex_chars.len())] as char;
    let mut sha = String::with_capacity(64);
    for _ in 0..64 {
        sha.push(digit);
    }
    GenerationMeta {
        id: format!("gen-{version}"),
        image_sha256: sha,
        version,
        security_version,
        signature_hex: String::new(),
    }
}

fn gen_ab_trace(rng: &mut XorShift64) -> AbFuzzTrace {
    let mut steps = Vec::new();
    let mut version = 1u64;
    let mut baseline_sv = 1 + (rng.pick(4) as u64);
    let init_slot = if rng.coin() { Slot::A } else { Slot::B };
    steps.push(AbFuzzStep::Init {
        slot: init_slot,
        generation: make_gen(rng, version, baseline_sv, false),
    });

    let len = 12 + rng.pick(13);
    for _ in 0..len {
        match rng.pick(10) {
            0..=3 => {
                version += 1;
                let tries = rng.pick(5) as u8;
                let candidate_sv = match rng.pick(3) {
                    0 => baseline_sv.saturating_sub(1 + (rng.pick(3) as u64)),
                    1 => baseline_sv,
                    _ => {
                        let next_sv = baseline_sv + 1 + (rng.pick(3) as u64);
                        if rng.coin() {
                            baseline_sv = next_sv;
                        }
                        next_sv
                    }
                };
                steps.push(AbFuzzStep::Stage {
                    generation: make_gen(rng, version, candidate_sv, true),
                    tries,
                });
            }
            4..=6 => steps.push(AbFuzzStep::Select),
            7 => {
                let slot = if rng.coin() { Slot::A } else { Slot::B };
                steps.push(AbFuzzStep::Confirm { slot });
            }
            8 => steps.push(AbFuzzStep::RollbackPending),
            _ => {
                version += 1;
                baseline_sv = rng.pick(6) as u64;
                let slot = if rng.coin() { Slot::A } else { Slot::B };
                steps.push(AbFuzzStep::Init {
                    slot,
                    generation: make_gen(rng, version, baseline_sv, true),
                });
            }
        }
    }
    AbFuzzTrace { steps }
}

fn format_opt_slot(slot: Option<Slot>) -> &'static str {
    match slot {
        None => "none",
        Some(s) => s.as_str(),
    }
}

fn format_opt_gen(gen_meta: Option<&GenerationMeta>) -> String {
    match gen_meta {
        None => "none".into(),
        Some(g) => format!("{}@{}", g.id, g.version),
    }
}

fn eval_ab_trace_rust(trace: &AbFuzzTrace) -> Result<String, String> {
    let mut cur: Option<BootState> = None;
    let mut outcomes = Vec::with_capacity(trace.steps.len());
    for step in &trace.steps {
        match step {
            AbFuzzStep::Init { slot, generation } => {
                match BootState::init(*slot, generation.clone()) {
                    Ok(s) => {
                        cur = Some(s);
                        outcomes.push("ok".to_owned());
                    }
                    Err(_) => outcomes.push("err".to_owned()),
                }
            }
            AbFuzzStep::Stage { generation, tries } => {
                if let Some(ref s) = cur {
                    match s.stage_update(generation.clone(), *tries) {
                        Ok(next) => {
                            cur = Some(next);
                            outcomes.push("ok".to_owned());
                        }
                        Err(_) => outcomes.push("err".to_owned()),
                    }
                } else {
                    outcomes.push("err".to_owned());
                }
            }
            AbFuzzStep::Select => {
                if let Some(ref s) = cur {
                    match s.select_boot_slot() {
                        Ok((next, dec)) => {
                            let tag = match dec {
                                BootDecision::Confirmed { slot, generation } => format!(
                                    "confirmed:{}:{}:{}",
                                    slot.as_str(),
                                    generation.id,
                                    generation.version
                                ),
                                BootDecision::Trial { slot, generation } => format!(
                                    "trial:{}:{}:{}",
                                    slot.as_str(),
                                    generation.id,
                                    generation.version
                                ),
                                BootDecision::RolledBack {
                                    slot,
                                    generation,
                                    failed_slot,
                                } => format!(
                                    "rolled_back:{}:{}:{}:{}",
                                    slot.as_str(),
                                    generation.id,
                                    generation.version,
                                    failed_slot.as_str()
                                ),
                            };
                            cur = Some(next);
                            outcomes.push(tag);
                        }
                        Err(_) => outcomes.push("err".to_owned()),
                    }
                } else {
                    outcomes.push("err".to_owned());
                }
            }
            AbFuzzStep::Confirm { slot } => {
                if let Some(ref s) = cur {
                    match s.confirm_boot(*slot) {
                        Ok(next) => {
                            cur = Some(next);
                            outcomes.push("ok".to_owned());
                        }
                        Err(_) => outcomes.push("err".to_owned()),
                    }
                } else {
                    outcomes.push("err".to_owned());
                }
            }
            AbFuzzStep::RollbackPending => {
                if let Some(ref s) = cur {
                    match s.rollback_pending() {
                        Ok((next, dec)) => {
                            let tag = match dec {
                                BootDecision::Confirmed { slot, generation } => format!(
                                    "confirmed:{}:{}:{}",
                                    slot.as_str(),
                                    generation.id,
                                    generation.version
                                ),
                                BootDecision::Trial { slot, generation } => format!(
                                    "trial:{}:{}:{}",
                                    slot.as_str(),
                                    generation.id,
                                    generation.version
                                ),
                                BootDecision::RolledBack {
                                    slot,
                                    generation,
                                    failed_slot,
                                } => format!(
                                    "rolled_back:{}:{}:{}:{}",
                                    slot.as_str(),
                                    generation.id,
                                    generation.version,
                                    failed_slot.as_str()
                                ),
                            };
                            cur = Some(next);
                            outcomes.push(tag);
                        }
                        Err(_) => outcomes.push("err".to_owned()),
                    }
                } else {
                    outcomes.push("err".to_owned());
                }
            }
        }
        if let Some(ref s) = cur
            && !s.is_well_formed()
        {
            return Err("Rust BootState violated is_well_formed()!".into());
        }
    }
    let state_str = match cur {
        None => "uninitialized".to_owned(),
        Some(ref s) => format!(
            "active={} gen_a={} gen_b={} pending={} tries={} last_rb={} min_sv={}",
            s.active_slot.as_str(),
            format_opt_gen(s.gen_a.as_ref()),
            format_opt_gen(s.gen_b.as_ref()),
            format_opt_slot(s.pending_slot),
            s.remaining_tries,
            format_opt_slot(s.last_rollback_from),
            s.min_security_version,
        ),
    };
    Ok(format!(
        "steps=[{}] state=[{state_str}]",
        outcomes.join(",")
    ))
}

fn run_ab_boot_fuzz(count: usize, lean_script: &Path) -> Result<(), String> {
    let tmp = env::temp_dir().join(format!("alembic-ab-fuzz-diff-{}", std::process::id()));
    fs::create_dir_all(&tmp).map_err(|e| format!("failed to create temp dir: {e}"))?;

    let lean_path = match ensure_lean_path(lean_script, &["JsonUtil", "AbBoot"], &tmp) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };

    let mut rng = XorShift64(0xAB00_5055_5245_2026);
    let mut traces = Vec::with_capacity(count);
    let mut rust_lines = Vec::with_capacity(count);
    let mut total_steps = 0usize;
    for _ in 0..count {
        let trace = gen_ab_trace(&mut rng);
        total_steps += trace.steps.len();
        let line = eval_ab_trace_rust(&trace)?;
        rust_lines.push(line);
        traces.push(trace);
    }

    let batch_path = tmp.join("ab_fuzz_batch.json");
    let json = serde_json::to_string(&traces).map_err(|e| e.to_string())?;
    if let Err(e) = fs::write(&batch_path, json) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("failed to write batch file: {e}"));
    }

    let lean_lines = run_lean_batch(lean_script, "--batch", &batch_path, &lean_path);
    let _ = fs::remove_dir_all(&tmp);
    let lean_lines = lean_lines?;

    if lean_lines.len() != count {
        return Err(format!(
            "lean returned {} line(s), expected {count}",
            lean_lines.len()
        ));
    }

    let mut mismatches = 0usize;
    for (i, (rust_line, lean_line)) in rust_lines.iter().zip(lean_lines.iter()).enumerate() {
        if rust_line != lean_line {
            eprintln!(
                "DIFF MISMATCH on ab_trace_{i:03}:\n  rust: {rust_line}\n  lean: {lean_line}"
            );
            mismatches += 1;
        }
    }
    if mismatches > 0 {
        return Err(format!(
            "AbBoot differential fuzz failed with {mismatches} mismatch(es)"
        ));
    }

    println!(
        "Differential fuzz verification passed across {count} randomized AbBoot traces ({total_steps} steps; Rust == Lean)."
    );
    Ok(())
}

// --- 3. StateMachine (state-btrfs) Differential Fuzzing ---

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum StateFuzzStep {
    InitVolume {
        name: String,
        mode: StateVolumeMode,
    },
    AcquirePermanent {
        vol: String,
        actor: String,
    },
    ReleasePermanent {
        vol: String,
        actor: String,
    },
    Branch {
        vol: String,
        base_snap: String,
        branch_id: String,
        intent: BranchIntent,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_session: Option<String>,
    },
    Seal {
        branch_id: String,
        new_snap_id: String,
    },
    Cas {
        vol: String,
        expected_base: String,
        new_snap: String,
    },
    Discard {
        branch_id: String,
    },
    Attach {
        branch_id: String,
        pid: u32,
    },
    Detach {
        branch_id: String,
    },
    SetTainted {
        branch_id: String,
        tainted: bool,
    },
    Rewind {
        vol: String,
        snapshot_id: String,
    },
    DeleteSnapshot {
        snap_id: String,
    },
    Cleanup,
}

#[derive(Serialize)]
struct StateFuzzTrace {
    steps: Vec<StateFuzzStep>,
}

fn gen_state_trace(rng: &mut XorShift64) -> StateFuzzTrace {
    let vol_names = ["v0", "v1", "v2"];
    let actors = ["svc0", "svc1"];
    let intents = [
        BranchIntent::Discard,
        BranchIntent::Commit,
        BranchIntent::Maint,
    ];

    let mut steps = Vec::new();
    let mut known_snaps: Vec<String> = vec!["v0-s0".into(), "v1-s0".into()];
    let mut known_branches: Vec<(String, String, String)> = Vec::new();
    let mut sealed_candidates: Vec<(String, String, String)> = Vec::new();
    let mut next_br = 0usize;
    let mut next_snap = 1usize;

    steps.push(StateFuzzStep::InitVolume {
        name: "v0".into(),
        mode: if rng.coin() {
            StateVolumeMode::Exclusive
        } else {
            StateVolumeMode::Branchable
        },
    });
    steps.push(StateFuzzStep::InitVolume {
        name: "v1".into(),
        mode: if rng.coin() {
            StateVolumeMode::Branchable
        } else {
            StateVolumeMode::Exclusive
        },
    });

    let len = 18 + rng.pick(13);
    for _ in 0..len {
        match rng.pick(26) {
            0 => {
                let name = if rng.pick(6) == 0 {
                    "..bad".into()
                } else {
                    vol_names[rng.pick(vol_names.len())].to_string()
                };
                if name == "v2" && !known_snaps.iter().any(|s| s == "v2-s0") {
                    known_snaps.push("v2-s0".into());
                }
                steps.push(StateFuzzStep::InitVolume {
                    name,
                    mode: if rng.coin() {
                        StateVolumeMode::Exclusive
                    } else {
                        StateVolumeMode::Branchable
                    },
                });
            }
            1..=2 => steps.push(StateFuzzStep::AcquirePermanent {
                vol: vol_names[rng.pick(vol_names.len())].to_string(),
                actor: actors[rng.pick(actors.len())].to_string(),
            }),
            3 => steps.push(StateFuzzStep::ReleasePermanent {
                vol: vol_names[rng.pick(vol_names.len())].to_string(),
                actor: actors[rng.pick(actors.len())].to_string(),
            }),
            4..=8 => {
                let vol = vol_names[rng.pick(vol_names.len())].to_string();
                let base_snap = if rng.coin() {
                    format!("{vol}-s0")
                } else {
                    known_snaps[rng.pick(known_snaps.len())].clone()
                };
                let branch_id = if !known_branches.is_empty() && rng.pick(7) == 0 {
                    known_branches[rng.pick(known_branches.len())].2.clone()
                } else {
                    next_br += 1;
                    let id = format!("b{next_br}");
                    known_branches.push((vol.clone(), base_snap.clone(), id.clone()));
                    id
                };
                let intent = intents[rng.pick(intents.len())];
                let owner_session = match rng.pick(4) {
                    0 => Some("agent-1".to_string()),
                    1 => Some("../bad".to_string()),
                    _ => None,
                };
                steps.push(StateFuzzStep::Branch {
                    vol,
                    base_snap,
                    branch_id,
                    intent,
                    owner_session,
                });
            }
            9..=11 => {
                let (vol, base_snap, branch_id) = if known_branches.is_empty() {
                    ("v0".into(), "v0-s0".into(), "b-missing".into())
                } else {
                    known_branches[rng.pick(known_branches.len())].clone()
                };
                let new_snap_id = if rng.pick(8) == 0 {
                    known_snaps[rng.pick(known_snaps.len())].clone()
                } else {
                    next_snap += 1;
                    let sid = format!("s{next_snap}");
                    known_snaps.push(sid.clone());
                    sealed_candidates.push((vol, base_snap, sid.clone()));
                    sid
                };
                steps.push(StateFuzzStep::Seal {
                    branch_id,
                    new_snap_id,
                });
            }
            12..=15 => {
                let (vol, expected_base, new_snap) = if !sealed_candidates.is_empty()
                    && rng.pick(3) != 0
                {
                    let (v, b, s) = sealed_candidates[rng.pick(sealed_candidates.len())].clone();
                    let base = if rng.pick(4) == 0 {
                        known_snaps[rng.pick(known_snaps.len())].clone()
                    } else {
                        b
                    };
                    (v, base, s)
                } else {
                    (
                        vol_names[rng.pick(vol_names.len())].to_string(),
                        known_snaps[rng.pick(known_snaps.len())].clone(),
                        known_snaps[rng.pick(known_snaps.len())].clone(),
                    )
                };
                steps.push(StateFuzzStep::Cas {
                    vol,
                    expected_base,
                    new_snap,
                });
            }
            16 => {
                let branch_id = if known_branches.is_empty() {
                    "b-missing".into()
                } else {
                    known_branches[rng.pick(known_branches.len())].2.clone()
                };
                steps.push(StateFuzzStep::Discard { branch_id });
            }
            17..=18 => {
                let branch_id = if known_branches.is_empty() {
                    "b-missing".into()
                } else {
                    known_branches[rng.pick(known_branches.len())].2.clone()
                };
                steps.push(StateFuzzStep::Attach {
                    branch_id,
                    pid: std::process::id(),
                });
            }
            19 => {
                let branch_id = if known_branches.is_empty() {
                    "b-missing".into()
                } else {
                    known_branches[rng.pick(known_branches.len())].2.clone()
                };
                steps.push(StateFuzzStep::Detach { branch_id });
            }
            20..=21 => {
                let branch_id = if known_branches.is_empty() {
                    "b-missing".into()
                } else {
                    known_branches[rng.pick(known_branches.len())].2.clone()
                };
                steps.push(StateFuzzStep::SetTainted {
                    branch_id,
                    tainted: rng.coin(),
                });
            }
            22 => {
                let vol = vol_names[rng.pick(vol_names.len())].to_string();
                let snapshot_id = if rng.coin() {
                    format!("{vol}-s0")
                } else {
                    known_snaps[rng.pick(known_snaps.len())].clone()
                };
                steps.push(StateFuzzStep::Rewind { vol, snapshot_id });
            }
            23..=24 => {
                let snap_id = if rng.pick(6) == 0 {
                    "..bad".into()
                } else if rng.pick(4) == 0 {
                    "missing-snap".into()
                } else {
                    known_snaps[rng.pick(known_snaps.len())].clone()
                };
                steps.push(StateFuzzStep::DeleteSnapshot { snap_id });
            }
            _ => steps.push(StateFuzzStep::Cleanup),
        }
    }
    StateFuzzTrace { steps }
}

fn outcome_tag<T>(res: StateResult<T>) -> Result<&'static str, String> {
    match res {
        Ok(_) => Ok("ok"),
        Err(StateError::InvalidId(_)) => Ok("err:invalid_id"),
        Err(StateError::AlreadyExists(_)) => Ok("err:already_exists"),
        Err(StateError::NotFound(_)) => Ok("err:not_found"),
        Err(StateError::PolicyViolation(_)) => Ok("err:policy_violation"),
        Err(StateError::LeaseConflict { .. }) => Ok("err:lease_conflict"),
        Err(StateError::BranchInUse { .. }) => Ok("err:branch_in_use"),
        Err(StateError::CasConflict(_)) => Ok("err:cas_conflict"),
        Err(other) => Err(format!("unexpected storage/io error: {other}")),
    }
}

fn format_mode(mode: StateVolumeMode) -> &'static str {
    match mode {
        StateVolumeMode::Exclusive => "exclusive",
        StateVolumeMode::Branchable => "branchable",
    }
}

fn format_lease(lease: &Lease) -> String {
    match lease {
        Lease::None => "none".into(),
        Lease::Permanent(h) => format!("permanent({h})"),
        Lease::Maint(b) => format!("maint({b})"),
    }
}

fn format_intent(intent: BranchIntent) -> &'static str {
    match intent {
        BranchIntent::Discard => "discard",
        BranchIntent::Commit => "commit",
        BranchIntent::Maint => "maint",
    }
}

fn eval_state_trace_rust(trace: &StateFuzzTrace, trace_dir: &Path) -> Result<String, String> {
    let mut mgr = StateManager::open(trace_dir, DirCopyDriver).map_err(|e| e.to_string())?;
    let mut outcomes = Vec::with_capacity(trace.steps.len());

    for step in &trace.steps {
        let tag = match step {
            StateFuzzStep::InitVolume { name, mode } => outcome_tag(mgr.init_volume(name, *mode))?,
            StateFuzzStep::AcquirePermanent { vol, actor } => {
                outcome_tag(mgr.acquire_permanent_lease(vol, actor))?
            }
            StateFuzzStep::ReleasePermanent { vol, actor } => {
                outcome_tag(mgr.release_permanent_lease(vol, actor))?
            }
            StateFuzzStep::Branch {
                vol,
                base_snap,
                branch_id,
                intent,
                owner_session,
            } => outcome_tag(mgr.branch_rw_with_owner(&state_btrfs::BranchOpts {
                volume: vol,
                base_snap,
                branch_id,
                intent: *intent,
                tainted: false,
                created_by_planner: owner_session.is_some(),
                owner_session: owner_session.clone(),
            }))?,
            StateFuzzStep::Seal {
                branch_id,
                new_snap_id,
            } => outcome_tag(mgr.seal_ro(branch_id, new_snap_id))?,
            StateFuzzStep::Cas {
                vol,
                expected_base,
                new_snap,
            } => outcome_tag(mgr.cas_head(vol, expected_base, new_snap))?,
            StateFuzzStep::Discard { branch_id } => outcome_tag(mgr.discard_branch(branch_id))?,
            StateFuzzStep::Attach { branch_id, pid } => {
                outcome_tag(mgr.attach_branch(branch_id, *pid))?
            }
            StateFuzzStep::Detach { branch_id } => outcome_tag(mgr.detach_branch(branch_id))?,
            StateFuzzStep::SetTainted { branch_id, tainted } => {
                outcome_tag(mgr.set_branch_tainted(branch_id, *tainted))?
            }
            StateFuzzStep::Rewind { vol, snapshot_id } => {
                outcome_tag(mgr.rewind_volume(vol, snapshot_id))?
            }
            StateFuzzStep::DeleteSnapshot { snap_id } => {
                outcome_tag(mgr.delete_unreferenced_snapshot(snap_id))?
            }
            StateFuzzStep::Cleanup => outcome_tag(mgr.cleanup_uncommitted())?,
        };
        outcomes.push(tag);
    }

    let status = mgr.status().map_err(|e| e.to_string())?;
    let vol_strs: Vec<String> = status
        .volumes
        .iter()
        .map(|v| {
            format!(
                "{}:{}:{}:{}",
                v.name,
                format_mode(v.mode),
                v.head,
                format_lease(&v.lease)
            )
        })
        .collect();
    let snap_strs: Vec<String> = status
        .snapshots
        .iter()
        .map(|s| {
            format!(
                "{}:{}:{}:{}",
                s.id, s.volume, s.retained_conflict, s.tainted
            )
        })
        .collect();
    let br_strs: Vec<String> = status
        .branches
        .iter()
        .map(|b| {
            let sealed = b.sealed_snap.as_deref().unwrap_or("none");
            let pid_str = b
                .attached_pid
                .map_or_else(|| "none".to_string(), |p| p.to_string());
            let owner_str = b.owner_session.as_deref().unwrap_or("none");
            format!(
                "{}:{}:{}:{}:{}:{}:{}:{}",
                b.id,
                b.volume,
                format_intent(b.intent),
                b.frozen,
                sealed,
                b.tainted,
                pid_str,
                owner_str
            )
        })
        .collect();

    Ok(format!(
        "steps=[{}] vols=[{}] snaps=[{}] branches=[{}]",
        outcomes.join(","),
        vol_strs.join(","),
        snap_strs.join(","),
        br_strs.join(","),
    ))
}

fn run_state_btrfs_fuzz(count: usize, lean_script: &Path) -> Result<(), String> {
    let tmp = env::temp_dir().join(format!("alembic-state-fuzz-diff-{}", std::process::id()));
    fs::create_dir_all(&tmp).map_err(|e| format!("failed to create temp dir: {e}"))?;

    let lean_path = match ensure_lean_path(lean_script, &["JsonUtil", "StateMachine"], &tmp) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };

    let mut rng = XorShift64(0x5741_5445_5055_2026);
    let mut traces = Vec::with_capacity(count);
    let mut rust_lines = Vec::with_capacity(count);
    let mut total_steps = 0usize;
    for i in 0..count {
        let trace = gen_state_trace(&mut rng);
        total_steps += trace.steps.len();
        let trace_dir = tmp.join(format!("trace_{i:03}"));
        let line = match eval_state_trace_rust(&trace, &trace_dir) {
            Ok(l) => l,
            Err(e) => {
                let _ = fs::remove_dir_all(&tmp);
                return Err(e);
            }
        };
        let _ = fs::remove_dir_all(&trace_dir);
        rust_lines.push(line);
        traces.push(trace);
    }

    let batch_path = tmp.join("state_fuzz_batch.json");
    let json = serde_json::to_string(&traces).map_err(|e| e.to_string())?;
    if let Err(e) = fs::write(&batch_path, json) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("failed to write batch file: {e}"));
    }

    let lean_lines = run_lean_batch(lean_script, "--batch", &batch_path, &lean_path);
    let _ = fs::remove_dir_all(&tmp);
    let lean_lines = lean_lines?;

    if lean_lines.len() != count {
        return Err(format!(
            "lean returned {} line(s), expected {count}",
            lean_lines.len()
        ));
    }

    let mut mismatches = 0usize;
    for (i, (rust_line, lean_line)) in rust_lines.iter().zip(lean_lines.iter()).enumerate() {
        if rust_line != lean_line {
            eprintln!(
                "DIFF MISMATCH on state_trace_{i:03}:\n  rust: {rust_line}\n  lean: {lean_line}"
            );
            mismatches += 1;
        }
    }
    if mismatches > 0 {
        return Err(format!(
            "StateMachine differential fuzz failed with {mismatches} mismatch(es)"
        ));
    }

    let mut ok_steps = 0usize;
    let mut cas_conflicts = 0usize;
    let mut lease_conflicts = 0usize;
    for line in &rust_lines {
        if let Some(steps_part) = line
            .strip_prefix("steps=[")
            .and_then(|s| s.split(']').next())
        {
            for tok in steps_part.split(',') {
                match tok {
                    "ok" => ok_steps += 1,
                    "err:cas_conflict" => cas_conflicts += 1,
                    "err:lease_conflict" => lease_conflicts += 1,
                    _ => {}
                }
            }
        }
    }

    println!(
        "Differential fuzz verification passed across {count} randomized StateMachine traces ({total_steps} steps: {ok_steps} ok, {cas_conflicts} cas_conflict, {lease_conflicts} lease_conflict; Rust == Lean)."
    );
    Ok(())
}

// --- CLI ---

fn parse_trusted_keys_flag(args: &[String]) -> Result<(Vec<[u8; 32]>, Vec<String>), String> {
    let mut trusted_keys = Vec::new();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--trusted-keys" {
            let Some(path) = args.get(i + 1) else {
                return Err("--trusted-keys requires a path to a JSON array of hex pubkeys".into());
            };
            trusted_keys.extend(load_trusted_pubkeys(Path::new(path))?);
            i += 2;
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }
    Ok((trusted_keys, positional))
}

fn parse_positive_count(raw: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| "count must be a positive integer".to_string())
}

fn run_planner_taint_fuzz(count: usize, lean_script: &Path) -> Result<(), String> {
    use alembic_gatekeeper::{
        PlannerTaintState, VolumeTaintInfo, check_agent_session_start, check_planner_volume_read,
        check_planner_workspace_taint, record_planner_taint_state,
    };

    let tmp = env::temp_dir().join(format!("alembic-ptaint-fuzz-diff-{}", std::process::id()));
    fs::create_dir_all(&tmp).map_err(|e| format!("failed to create temp dir: {e}"))?;
    let lean_path = match ensure_lean_path(lean_script, &["JsonUtil", "Gatekeeper"], &tmp) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };

    let vol_pool = [
        VolumeTaintInfo {
            id: "v-pub-t".into(),
            sensitive: false,
            untrusted: false,
        },
        VolumeTaintInfo {
            id: "v-pub-u".into(),
            sensitive: false,
            untrusted: true,
        },
        VolumeTaintInfo {
            id: "v-sens-t".into(),
            sensitive: true,
            untrusted: false,
        },
        VolumeTaintInfo {
            id: "v-sens-u".into(),
            sensitive: true,
            untrusted: true,
        },
    ];
    let rand_egress = |rng: &mut XorShift64| match rng.pick(4) {
        0 => EgressClass::None,
        1 => EgressClass::Restricted {
            policy_id: "pol-a".into(),
        },
        2 => EgressClass::Restricted {
            policy_id: "pol-b".into(),
        },
        _ => EgressClass::Unrestricted,
    };

    let mut rng = XorShift64(0x91A4_E57A_1700_2026);
    let mut entries = Vec::with_capacity(count);
    let mut rust_lines = Vec::with_capacity(count);
    for i in 0..count {
        if i % 3 == 0 {
            let eg = rand_egress(&mut rng);
            let n = rng.pick(4);
            let vols: Vec<VolumeTaintInfo> = (0..n)
                .map(|_| vol_pool[rng.pick(vol_pool.len())].clone())
                .collect();
            let line = if check_agent_session_start(&eg, &vols).is_ok() {
                "ok"
            } else {
                "deny"
            }
            .to_string();
            entries.push(serde_json::json!({
                "kind": "agent_start",
                "egress": eg,
                "vols": vols,
                "dry_run": false,
                "steps": [],
            }));
            rust_lines.push(line);
        } else {
            let mut st = PlannerTaintState::default();
            let mut step_jsons = Vec::new();
            let mut outs = Vec::new();
            let nsteps = 4 + rng.pick(8);
            for _ in 0..nsteps {
                match rng.pick(3) {
                    0 => {
                        let v = vol_pool[rng.pick(vol_pool.len())].clone();
                        outs.push(if check_planner_volume_read(&st, &v).is_ok() {
                            "ok"
                        } else {
                            "deny"
                        });
                        step_jsons.push(serde_json::json!({ "op": "check_vol", "vol": v }));
                    }
                    1 => {
                        let eg = rand_egress(&mut rng);
                        let nv = rng.pick(4);
                        let vols: Vec<VolumeTaintInfo> = (0..nv)
                            .map(|_| vol_pool[rng.pick(vol_pool.len())].clone())
                            .collect();
                        let dry = rng.coin();
                        outs.push(
                            if check_planner_workspace_taint(&st, &eg, &vols, dry).is_ok() {
                                "ok"
                            } else {
                                "deny"
                            },
                        );
                        step_jsons.push(serde_json::json!({
                            "op": "check_ws",
                            "egress": eg,
                            "vols": vols,
                            "dry_run": dry,
                        }));
                    }
                    _ => {
                        let ns = rng.pick(3);
                        let sens: Vec<String> = (0..ns)
                            .map(|_| vol_pool[rng.pick(vol_pool.len())].id.clone())
                            .collect();
                        let untr = rng.coin();
                        record_planner_taint_state(&mut st, &sens, untr);
                        outs.push("ok");
                        step_jsons.push(serde_json::json!({
                            "op": "record",
                            "sens_vols": sens,
                            "untrusted": untr,
                        }));
                    }
                }
            }
            let sens_sorted: Vec<&str> = st
                .sensitive_volumes_read
                .iter()
                .map(String::as_str)
                .collect();
            rust_lines.push(format!(
                "outs=[{}] rs={} ru={} vols=[{}]",
                outs.join(","),
                st.read_sensitive,
                st.read_untrusted,
                sens_sorted.join(",")
            ));
            entries.push(serde_json::json!({
                "kind": "session",
                "egress": EgressClass::None,
                "vols": [],
                "dry_run": false,
                "steps": step_jsons,
            }));
        }
    }

    let batch_path = tmp.join("planner_taint_batch.json");
    let json = serde_json::to_string(&entries).map_err(|e| e.to_string())?;
    if let Err(e) = fs::write(&batch_path, json) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("failed to write batch file: {e}"));
    }
    let lean_lines = run_lean_batch(lean_script, "--planner-taint", &batch_path, &lean_path);
    let _ = fs::remove_dir_all(&tmp);
    let lean_lines = lean_lines?;
    if lean_lines.len() != count {
        return Err(format!(
            "lean returned {} line(s), expected {count}",
            lean_lines.len()
        ));
    }
    let mut mismatches = 0usize;
    for (i, (r, l)) in rust_lines.iter().zip(lean_lines.iter()).enumerate() {
        if r != l {
            eprintln!("DIFF MISMATCH on planner_taint_{i:03}:\n  rust: {r}\n  lean: {l}");
            mismatches += 1;
        }
    }
    if mismatches > 0 {
        return Err(format!(
            "planner-taint differential fuzz failed with {mismatches} mismatch(es)"
        ));
    }
    println!(
        "Differential fuzz verification passed across {count} randomized planner-taint/agent-start cases (Rust == Lean)."
    );
    Ok(())
}

fn usage() {
    eprintln!(
        "Usage:\n\
         \x20 alembic-fuzz-diff gatekeeper-fixtures [--trusted-keys <keys.json>] <dir> <CheckFixture.lean>\n\
         \x20 alembic-fuzz-diff gatekeeper <count> <CheckFixture.lean>\n\
         \x20 alembic-fuzz-diff planner-taint <count> <CheckFixture.lean>\n\
         \x20 alembic-fuzz-diff ab-boot <count> <CheckAbBoot.lean>\n\
         \x20 alembic-fuzz-diff state-btrfs <count> <CheckStateMachine.lean>"
    );
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let (trusted_keys, positional) = match parse_trusted_keys_flag(&raw_args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::from(2);
        }
    };
    let refs: Vec<&str> = positional.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["gatekeeper-fixtures", dir, lean_script] => {
            run_gatekeeper_fixtures(Path::new(dir), Path::new(lean_script), &trusted_keys)
        }
        ["gatekeeper", count, lean_script] => match parse_positive_count(count) {
            Ok(n) => run_gatekeeper_fuzz(n, Path::new(lean_script)),
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::from(2)
            }
        },
        ["planner-taint", count, lean_script] => match parse_positive_count(count) {
            Ok(n) => match run_planner_taint_fuzz(n, Path::new(lean_script)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    ExitCode::from(1)
                }
            },
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::from(2)
            }
        },
        ["ab-boot", count, lean_script] => match parse_positive_count(count) {
            Ok(n) => match run_ab_boot_fuzz(n, Path::new(lean_script)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    ExitCode::from(1)
                }
            },
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::from(2)
            }
        },
        ["state-btrfs", count, lean_script] => match parse_positive_count(count) {
            Ok(n) => match run_state_btrfs_fuzz(n, Path::new(lean_script)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    ExitCode::from(1)
                }
            },
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::from(2)
            }
        },
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}
