#![forbid(unsafe_code)]

use std::fs;
use std::io::Cursor;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use alembic_ab_boot::{
    BootStore, GenerationMeta, Slot, sha256_bytes, sign_generation, verifying_key_from_signing_key,
};
use alembic_control_api::{ClientRole, ControlServer, current_euid, serve_unix_listener_for_role};
use alembic_gatekeeper::{DEFAULT_POLICY_FILENAME, EgressClass, HostPolicyStore};
use alembicctl::{BranchRunner, CliError, RunOutcome, VmmBranchRunner, execute};
use serde_json::Value;
use state_btrfs::{DirCopyDriver, StateManager};

const BOOT_SK: [u8; 32] = [0x17; 32];
const OVERRIDE_SK: [u8; 32] = [0x53; 32];

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestEnv {
    root: PathBuf,
    operator_sock: PathBuf,
    state_root: PathBuf,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn spawn_live_server(label: &str) -> TestEnv {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "alembicctl-test-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let state_root = root.join("state");
    let state = StateManager::open(&state_root, DirCopyDriver).unwrap();
    let boot = BootStore::new(state_root.join("boot_state.json"));
    let policy = HostPolicyStore::new(state_root.join(DEFAULT_POLICY_FILENAME));
    let boot_vk = verifying_key_from_signing_key(&BOOT_SK);

    let gen1 = sign_generation(
        &GenerationMeta {
            id: "gen-1".into(),
            image_sha256: "a".repeat(64),
            version: 1,
            security_version: 2,
            signature_hex: String::new(),
        },
        &BOOT_SK,
    )
    .unwrap();
    boot.init(Slot::A, gen1).unwrap();

    let uid = current_euid();
    let server = Arc::new(ControlServer::with_config(
        state,
        boot,
        policy,
        state_root.clone(),
        boot_vk,
        vec![uid],
        vec![uid],
    ));

    let operator_sock = root.join("control.sock");
    let listener = UnixListener::bind(&operator_sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    TestEnv {
        root,
        operator_sock,
        state_root,
    }
}

struct MockRunner {
    fail_with: Option<String>,
}

impl MockRunner {
    fn ok() -> Self {
        Self { fail_with: None }
    }

    fn failing(msg: &str) -> Self {
        Self {
            fail_with: Some(msg.to_string()),
        }
    }
}

impl BranchRunner for MockRunner {
    fn run_branch(
        &self,
        branch_path: &Path,
        rootfs_override: Option<&Path>,
        command: &[String],
    ) -> Result<RunOutcome, String> {
        if let Some(err) = &self.fail_with {
            return Err(err.clone());
        }
        // Simple command interpreter for tests:
        //   write <file> <content>
        //   delete <file>
        match command.first().map(String::as_str) {
            Some("write") => {
                let rel = command.get(1).ok_or("missing file")?;
                let body = command.get(2).ok_or("missing body")?;
                let target = branch_path.join(rel);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&target, body.as_bytes()).map_err(|e| e.to_string())?;
                let rootfs_tag = rootfs_override
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "default".to_string());
                Ok(RunOutcome {
                    exit_code: 0,
                    output: format!("wrote {rel} (rootfs={rootfs_tag})\n"),
                })
            }
            Some("delete") => {
                let rel = command.get(1).ok_or("missing file")?;
                fs::remove_file(branch_path.join(rel)).map_err(|e| e.to_string())?;
                Ok(RunOutcome {
                    exit_code: 0,
                    output: format!("deleted {rel}\n"),
                })
            }
            other => Err(format!("unsupported mock command: {other:?}")),
        }
    }
}

fn run_cli(
    sock: &Path,
    extra: &[&str],
    runner: &dyn BranchRunner,
    stdin_text: &str,
) -> Result<(String, String), CliError> {
    let mut args = vec!["--socket".to_string(), sock.display().to_string()];
    args.extend(extra.iter().map(|s| (*s).to_string()));
    let mut stdin = Cursor::new(stdin_text.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    execute(&args, runner, &mut stdin, &mut stdout, &mut stderr)?;
    Ok((
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    ))
}

fn run_cli_raw(
    sock: &Path,
    extra: &[&str],
    runner: &dyn BranchRunner,
    stdin_text: &str,
) -> (Result<(), CliError>, String, String) {
    let mut args = vec!["--socket".to_string(), sock.display().to_string()];
    args.extend(extra.iter().map(|s| (*s).to_string()));
    let mut stdin = Cursor::new(stdin_text.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let res = execute(&args, runner, &mut stdin, &mut stdout, &mut stderr);
    (
        res,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn end_to_end_cli_status_volumes_label_run_taint_declassify_discard_and_rewind() {
    let env = spawn_live_server("e2e-main");
    let runner = MockRunner::ok();

    // 1. status (human + --json)
    let (out, _) = run_cli(&env.operator_sock, &["status"], &runner, "").unwrap();
    assert!(out.contains("Boot: slot=a gen=gen-1 (v1, sv=2) min_sv=2"));
    assert!(out.contains("Volumes (0):"));

    let (json_out, _) = run_cli(&env.operator_sock, &["--json", "status"], &runner, "").unwrap();
    let status_val: Value = serde_json::from_str(&json_out).expect("valid status JSON");
    assert_eq!(status_val["boot"]["active_slot"], "a");
    assert_eq!(status_val["volumes"].as_array().unwrap().len(), 0);

    // 2. volumes init (two Sensitive + Trusted branchable volumes) + volumes listing
    let (init_out, _) = run_cli(
        &env.operator_sock,
        &[
            "volumes",
            "init",
            "docs",
            "--mode",
            "branchable",
            "--sensitivity",
            "sensitive",
            "--integrity",
            "trusted",
        ],
        &runner,
        "",
    )
    .unwrap();
    assert!(init_out.contains("Initialized volume 'docs'"));

    let (init2_json, _) = run_cli(
        &env.operator_sock,
        &[
            "volumes",
            "init",
            "clean",
            "--mode",
            "branchable",
            "--sensitivity",
            "sensitive",
            "--integrity",
            "trusted",
            "--json",
        ],
        &runner,
        "",
    )
    .unwrap();
    let init2_val: Value = serde_json::from_str(&init2_json).expect("valid volumes init JSON");
    assert_eq!(init2_val["volume"]["name"], "clean");
    assert_eq!(init2_val["volume"]["head"], "clean-s0");
    assert_eq!(init2_val["sensitivity"], "sensitive");
    assert_eq!(init2_val["integrity"], "trusted");

    let (vols_out, _) = run_cli(&env.operator_sock, &["volumes"], &runner, "").unwrap();
    assert!(vols_out.contains("docs [mode=branchable head=docs-s0"));
    assert!(vols_out.contains("snap docs-s0"));

    let (vols_json, _) = run_cli(&env.operator_sock, &["volumes", "--json"], &runner, "").unwrap();
    let vols_val: Value = serde_json::from_str(&vols_json).expect("valid volumes JSON");
    assert_eq!(vols_val["volumes"].as_array().unwrap().len(), 2);

    // 3. run Keep + automatic taint preservation (untrusted workspace without --declassify)
    let (run_taint_out, _) = run_cli(
        &env.operator_sock,
        &[
            "run",
            "--volume",
            "docs",
            "--branch",
            "b-taint",
            "--egress",
            "none",
            "--integrity",
            "untrusted",
            "--rootfs",
            "/opt/test-rootfs",
            "--yes",
            "--",
            "write",
            "draft.txt",
            "hello-untrusted\n",
        ],
        &runner,
        "",
    )
    .unwrap();
    assert!(run_taint_out.contains("rootfs=/opt/test-rootfs"));
    assert!(run_taint_out.contains("+ draft.txt"));
    assert!(run_taint_out.contains("taint preserved"));
    assert!(run_taint_out.contains("integrity=untrusted"));

    // Verify status JSON now shows `docs` marked `integrity = "untrusted"` and new HEAD.
    let (post_taint_json, _) =
        run_cli(&env.operator_sock, &["status", "--json"], &runner, "").unwrap();
    let post_taint: Value = serde_json::from_str(&post_taint_json).unwrap();
    let docs_vol = post_taint["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "docs")
        .unwrap();
    assert_eq!(docs_vol["integrity"], "untrusted");
    assert_eq!(docs_vol["sensitivity"], "sensitive");
    let tainted_snap = docs_vol["head"].as_str().unwrap().to_string();
    assert_ne!(tainted_snap, "docs-s0");

    // 4. run Keep + explicit --declassify (via interactive prompt "k\n" + --json)
    let (declass_json, declass_err) = run_cli(
        &env.operator_sock,
        &[
            "--json",
            "run",
            "--volume",
            "clean",
            "--branch",
            "b-declass",
            "--egress",
            "none",
            "--integrity",
            "untrusted",
            "--declassify",
            "--",
            "write",
            "reviewed.txt",
            "human-reviewed\n",
        ],
        &runner,
        "keep\n",
    )
    .unwrap();
    assert!(declass_err.contains("Keep changes to 'clean'?"));
    let declass_val: Value = serde_json::from_str(&declass_json).expect("valid run --json");
    assert_eq!(declass_val["outcome"], "committed");
    assert_eq!(declass_val["tainted"], false);
    assert_eq!(declass_val["declassified"], true);
    assert_eq!(declass_val["diff"][0]["path"], "reviewed.txt");
    assert_eq!(declass_val["diff"][0]["kind"], "added");

    let (post_declass_json, _) =
        run_cli(&env.operator_sock, &["status", "--json"], &runner, "").unwrap();
    let post_declass: Value = serde_json::from_str(&post_declass_json).unwrap();
    let clean_vol = post_declass["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "clean")
        .unwrap();
    assert_eq!(clean_vol["integrity"], "trusted");

    // 5. run Discard via `--no` (zero drift, zero leaked branches)
    let (discard_json, _) = run_cli(
        &env.operator_sock,
        &[
            "run",
            "--volume",
            "clean",
            "--branch",
            "b-discard",
            "--no",
            "--json",
            "--",
            "write",
            "throwaway.txt",
            "discard-me\n",
        ],
        &runner,
        "",
    )
    .unwrap();
    let discard_val: Value = serde_json::from_str(&discard_json).expect("valid discard JSON");
    assert_eq!(discard_val["outcome"], "discarded");
    assert_eq!(discard_val["diff"][0]["path"], "throwaway.txt");

    // 6. run Runner failure cleans up branch automatically
    let failing_runner = MockRunner::failing("simulated microVM crash");
    let (fail_res, _, _) = run_cli_raw(
        &env.operator_sock,
        &[
            "run", "--volume", "clean", "--branch", "b-crash", "--yes", "--", "write", "x", "y",
        ],
        &failing_runner,
        "",
    );
    assert!(matches!(fail_res, Err(CliError::Runner(_))));

    let (after_crash_json, _) =
        run_cli(&env.operator_sock, &["status", "--json"], &runner, "").unwrap();
    let after_crash: Value = serde_json::from_str(&after_crash_json).unwrap();
    assert_eq!(
        after_crash["branches"].as_array().unwrap().len(),
        0,
        "failed runner must discard branch cleanly"
    );

    // 7. label subcommand (human + --json)
    let (label_json, _) = run_cli(
        &env.operator_sock,
        &[
            "label",
            "docs",
            "--sensitivity",
            "public",
            "--integrity",
            "trusted",
            "--json",
        ],
        &runner,
        "",
    )
    .unwrap();
    let label_val: Value = serde_json::from_str(&label_json).expect("valid label JSON");
    assert_eq!(label_val["volume"], "docs");
    assert_eq!(label_val["sensitivity"], "public");
    assert_eq!(label_val["integrity"], "trusted");

    // 8. rewind subcommand (back to `docs-s0`, then back to `tainted_snap` with --json)
    let (rewind_out, _) = run_cli(
        &env.operator_sock,
        &["rewind", "docs", "docs-s0"],
        &runner,
        "",
    )
    .unwrap();
    assert!(rewind_out.contains("Rewound volume 'docs' HEAD to 'docs-s0'"));

    let (rewind_json, _) = run_cli(
        &env.operator_sock,
        &["rewind", "docs", &tainted_snap, "--json"],
        &runner,
        "",
    )
    .unwrap();
    let rewind_val: Value = serde_json::from_str(&rewind_json).expect("valid rewind JSON");
    assert_eq!(rewind_val["volume"]["head"], tainted_snap);
}

#[test]
fn end_to_end_override_trust_key_sign_and_admitted_run_plus_update_stage_and_confirm() {
    let env = spawn_live_server("e2e-override-update");
    let runner = MockRunner::ok();

    // 1. Initialize Sensitive + Trusted volume `vault`.
    run_cli(
        &env.operator_sock,
        &[
            "volumes",
            "init",
            "vault",
            "--mode",
            "branchable",
            "--sensitivity",
            "sensitive",
            "--integrity",
            "trusted",
        ],
        &runner,
        "",
    )
    .unwrap();

    // 2. Write local Ed25519 private signing key (32 raw bytes) — never sent over socket.
    let sk_path = env.root.join("operator-override.key");
    fs::write(&sk_path, OVERRIDE_SK).unwrap();

    // Trust only the derived public key via `override trust-key --signing-key-file`.
    let (trust_json, _) = run_cli(
        &env.operator_sock,
        &[
            "override",
            "trust-key",
            "--signing-key-file",
            &sk_path.display().to_string(),
            "--json",
        ],
        &runner,
        "",
    )
    .unwrap();
    let trust_val: Value = serde_json::from_str(&trust_json).expect("valid trust-key JSON");
    let pubkey_hex = trust_val["pubkey_hex"].as_str().unwrap();
    assert_eq!(pubkey_hex.len(), 64);
    assert_eq!(
        trust_val["trusted_override_pubkeys_hex"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 3. Attempt untrusted + sensitive + unrestricted run WITHOUT override -> PolicyDenied with spec_hash!
    let (denied_res, denied_stdout, _) = run_cli_raw(
        &env.operator_sock,
        &[
            "--json",
            "run",
            "--volume",
            "vault",
            "--branch",
            "b-ovr",
            "--egress",
            "unrestricted",
            "--integrity",
            "untrusted",
            "--yes",
            "--",
            "write",
            "exfil.txt",
            "override-approved\n",
        ],
        &runner,
        "",
    );
    assert!(matches!(denied_res, Err(CliError::PolicyDenied(_))));
    let denied_val: Value = serde_json::from_str(&denied_stdout).expect("valid denied JSON");
    assert_eq!(denied_val["outcome"], "denied");
    let spec_hash = denied_val["spec_hash"].as_str().expect("spec_hash present");
    assert_eq!(spec_hash.len(), 64);
    assert!(!denied_val["reasons"].as_array().unwrap().is_empty());

    // 4. Sign a local Ed25519 OverrideGrant using `alembicctl override sign --out <grant.json>`.
    let grant_path = env.root.join("grant.json");
    let (sign_json, _) = run_cli(
        &env.operator_sock,
        &[
            "override",
            "sign",
            "--spec-hash",
            spec_hash,
            "--egress",
            "unrestricted",
            "--expires-in",
            "300",
            "--reason",
            "operator approved debug session",
            "--principal",
            "adrian@workstation",
            "--signing-key-file",
            &sk_path.display().to_string(),
            "--out",
            &grant_path.display().to_string(),
            "--json",
        ],
        &runner,
        "",
    )
    .unwrap();
    let sign_val: Value = serde_json::from_str(&sign_json).expect("valid sign JSON");
    assert_eq!(sign_val["grant"]["signer_pubkey_hex"], pubkey_hex);
    assert!(grant_path.exists());

    // 5. Re-run with `--override grant.json` -> ADMITTED and committed!
    let (admitted_json, _) = run_cli(
        &env.operator_sock,
        &[
            "--json",
            "run",
            "--volume",
            "vault",
            "--branch",
            "b-ovr",
            "--egress",
            "unrestricted",
            "--integrity",
            "untrusted",
            "--override",
            &grant_path.display().to_string(),
            "--yes",
            "--",
            "write",
            "exfil.txt",
            "override-approved\n",
        ],
        &runner,
        "",
    )
    .unwrap();
    let admitted_val: Value = serde_json::from_str(&admitted_json).expect("valid admitted JSON");
    assert_eq!(admitted_val["outcome"], "committed");
    assert_eq!(admitted_val["tainted"], true);
    assert_eq!(admitted_val["diff"][0]["path"], "exfil.txt");

    // 6. `alembicctl update stage` + `alembicctl update confirm --slot b`
    let gen2_art = env.root.join("gen2.bin");
    let gen2_bytes = b"#!/bin/sh\necho alembic-gen-2\n";
    fs::write(&gen2_art, gen2_bytes).unwrap();
    let gen2_meta = sign_generation(
        &GenerationMeta {
            id: "gen-2".into(),
            image_sha256: sha256_bytes(gen2_bytes),
            version: 2,
            security_version: 4,
            signature_hex: String::new(),
        },
        &BOOT_SK,
    )
    .unwrap();

    let (stage_json, _) = run_cli(
        &env.operator_sock,
        &[
            "update",
            "stage",
            "--generation",
            &gen2_meta.id,
            "--version",
            "2",
            "--security-version",
            "4",
            "--signature-hex",
            &gen2_meta.signature_hex,
            "--artifact",
            &gen2_art.display().to_string(),
            "--json",
        ],
        &runner,
        "",
    )
    .unwrap();
    let stage_val: Value = serde_json::from_str(&stage_json).expect("valid stage JSON");
    assert_eq!(stage_val["boot"]["active_slot"], "a");
    assert_eq!(stage_val["boot"]["pending_slot"], "b");
    assert_eq!(stage_val["boot"]["gen_b"]["id"], "gen-2");
    assert!(env.state_root.join("slots/b/gen").exists());

    let (confirm_json, _) = run_cli(
        &env.operator_sock,
        &["update", "confirm", "--slot", "b", "--json"],
        &runner,
        "",
    )
    .unwrap();
    let confirm_val: Value = serde_json::from_str(&confirm_json).expect("valid confirm JSON");
    assert_eq!(confirm_val["boot"]["active_slot"], "b");
    assert!(confirm_val["boot"]["pending_slot"].is_null());
    assert_eq!(confirm_val["boot"]["min_security_version"], 4);

    // 7. Verify `status` reflects confirmed Slot B + trusted override key.
    let (final_status, _) = run_cli(&env.operator_sock, &["status"], &runner, "").unwrap();
    assert!(final_status.contains("Boot: slot=b gen=gen-2 (v2, sv=4) min_sv=4"));
    assert!(final_status.contains(pubkey_hex));

    // 8. Also test hex-encoded signing key file + stdout `override sign` (no `--out`) + `--pubkey-hex`.
    let hex_sk_path = env.root.join("operator-override.hex");
    let hex_sk: String = OVERRIDE_SK.iter().map(|b| format!("{b:02x}")).collect();
    fs::write(&hex_sk_path, format!("{hex_sk}\n")).unwrap();

    let (stdout_grant, _) = run_cli(
        &env.operator_sock,
        &[
            "override",
            "sign",
            "--spec-hash",
            spec_hash,
            "--egress",
            "restricted:docs-ro",
            "--expires-in",
            "60",
            "--reason",
            "stdout test",
            "--principal",
            "adrian",
            "--signing-key-file",
            &hex_sk_path.display().to_string(),
        ],
        &runner,
        "",
    )
    .unwrap();
    let stdout_grant_val: Value =
        serde_json::from_str(&stdout_grant).expect("valid stdout grant JSON");
    assert_eq!(stdout_grant_val["signer_pubkey_hex"], pubkey_hex);
    assert_eq!(stdout_grant_val["target_egress"]["kind"], "restricted");
    assert_eq!(stdout_grant_val["target_egress"]["policy_id"], "docs-ro");

    let (trust_hex_out, _) = run_cli(
        &env.operator_sock,
        &["override", "trust-key", "--pubkey-hex", pubkey_hex],
        &runner,
        "",
    )
    .unwrap();
    assert!(trust_hex_out.contains(pubkey_hex));
}

#[test]
fn vmm_branch_runner_fails_closed_on_non_none_egress() {
    let vmm = VmmBranchRunner::from_env();
    let branch_dir = std::env::temp_dir().join("alembicctl-unused-branch");
    let cmd = vec!["echo".to_string(), "hi".to_string()];

    let restricted = EgressClass::Restricted {
        policy_id: "docs-ro".into(),
    };
    let err = vmm
        .run_on_branch(&branch_dir, None, &restricted, &cmd)
        .expect_err("VmmBranchRunner MUST fail closed for restricted egress");
    assert!(
        err.contains("egress_vsock") && err.contains("fail closed"),
        "unexpected error: {err}"
    );

    let err_unrestricted = vmm
        .run_on_branch(&branch_dir, None, &EgressClass::Unrestricted, &cmd)
        .expect_err("VmmBranchRunner MUST fail closed for unrestricted egress");
    assert!(
        err_unrestricted.contains("egress_vsock"),
        "unexpected error: {err_unrestricted}"
    );

    // Also verify `alembicctl run --egress restricted:...` fails closed with VmmBranchRunner
    // and discards the branch cleanly (zero leaked branches).
    let env = spawn_live_server("vmm-egress-deny");
    let mock = MockRunner::ok();
    run_cli(
        &env.operator_sock,
        &[
            "volumes",
            "init",
            "pub",
            "--mode",
            "branchable",
            "--sensitivity",
            "public",
            "--integrity",
            "untrusted",
        ],
        &mock,
        "",
    )
    .unwrap();
    let (res, _, _) = run_cli_raw(
        &env.operator_sock,
        &[
            "run",
            "--volume",
            "pub",
            "--branch",
            "b-egress-deny",
            "--egress",
            "restricted:docs-ro",
            "--yes",
            "--",
            "echo",
            "hi",
        ],
        &vmm,
        "",
    );
    assert!(
        matches!(res, Err(CliError::Runner(ref msg)) if msg.contains("egress_vsock")),
        "expected Runner error mentioning egress_vsock, got {res:?}"
    );
    let (status_json, _) = run_cli(&env.operator_sock, &["status", "--json"], &mock, "").unwrap();
    let status_val: Value = serde_json::from_str(&status_json).unwrap();
    assert_eq!(status_val["branches"].as_array().unwrap().len(), 0);
}

#[test]
fn discard_subcommand_recovers_dangling_branch_and_commit_failure_mentions_discard() {
    let env = spawn_live_server("discard-and-cas");
    let mock = MockRunner::ok();

    run_cli(
        &env.operator_sock,
        &[
            "volumes",
            "init",
            "notes",
            "--mode",
            "branchable",
            "--sensitivity",
            "public",
            "--integrity",
            "untrusted",
        ],
        &mock,
        "",
    )
    .unwrap();

    // Create a branch directly via Control API to simulate a dangling branch needing manual recovery.
    let ws = alembic_gatekeeper::WorkspaceReq {
        id: "ws-manual".into(),
        integrity: alembic_gatekeeper::Integrity::Untrusted,
        egress: EgressClass::None,
        mounts: vec![alembic_gatekeeper::MountSpec {
            volume_id: "notes".into(),
            intent: alembic_gatekeeper::MountIntent::BranchCommit,
            branch_id: Some("b-dangling".into()),
        }],
        secrets: vec![],
    };
    let _ = alembic_control_api::call_unix(
        &env.operator_sock,
        &alembic_control_api::ControlRequest::BranchVolume {
            volume: "notes".into(),
            branch_id: "b-dangling".into(),
            intent: state_btrfs::BranchIntent::Commit,
            workspace: ws,
            override_grant: None,
        },
    )
    .unwrap();

    // Discard via CLI (human output).
    let (disc_out, _) = run_cli(&env.operator_sock, &["discard", "b-dangling"], &mock, "").unwrap();
    assert!(disc_out.contains("Discarded branch 'b-dangling'"));

    // Create another dangling branch and discard with --json.
    let ws2 = alembic_gatekeeper::WorkspaceReq {
        id: "ws-manual-2".into(),
        integrity: alembic_gatekeeper::Integrity::Untrusted,
        egress: EgressClass::None,
        mounts: vec![alembic_gatekeeper::MountSpec {
            volume_id: "notes".into(),
            intent: alembic_gatekeeper::MountIntent::BranchCommit,
            branch_id: Some("b-dangling-2".into()),
        }],
        secrets: vec![],
    };
    let _ = alembic_control_api::call_unix(
        &env.operator_sock,
        &alembic_control_api::ControlRequest::BranchVolume {
            volume: "notes".into(),
            branch_id: "b-dangling-2".into(),
            intent: state_btrfs::BranchIntent::Commit,
            workspace: ws2,
            override_grant: None,
        },
    )
    .unwrap();
    let (disc_json, _) = run_cli(
        &env.operator_sock,
        &["discard", "b-dangling-2", "--json"],
        &mock,
        "",
    )
    .unwrap();
    let disc_val: Value = serde_json::from_str(&disc_json).unwrap();
    assert_eq!(disc_val["outcome"], "discarded");
    assert_eq!(disc_val["branch_id"], "b-dangling-2");

    // Simulate a CommitBranch CasConflict during `alembicctl run` and verify the error mentions `alembicctl discard <branch-id>`.
    struct RacingRunner {
        sock: PathBuf,
    }
    impl BranchRunner for RacingRunner {
        fn run_branch(
            &self,
            branch_path: &Path,
            _rootfs_override: Option<&Path>,
            _command: &[String],
        ) -> Result<RunOutcome, String> {
            fs::write(branch_path.join("mine.txt"), b"mine").map_err(|e| e.to_string())?;
            // Concurrent CommitBranch / DiscardBranch against the live attached branch must fail closed.
            let mid_commit = alembic_control_api::call_unix(
                &self.sock,
                &alembic_control_api::ControlRequest::CommitBranch {
                    volume: "notes".into(),
                    branch_id: "b-victim".into(),
                    declassify: false,
                },
            )
            .map_err(|e| e.to_string())?;
            match mid_commit {
                alembic_control_api::ControlResponse::Error { code, message }
                    if code == alembic_control_api::ErrorCode::StateError
                        && message.contains("currently mounted") => {}
                other => {
                    return Err(format!(
                        "expected CommitBranch on attached b-victim to fail with currently mounted, got {other:?}"
                    ));
                }
            }
            let ws_racer = alembic_gatekeeper::WorkspaceReq {
                id: "ws-racer".into(),
                integrity: alembic_gatekeeper::Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![alembic_gatekeeper::MountSpec {
                    volume_id: "notes".into(),
                    intent: alembic_gatekeeper::MountIntent::BranchCommit,
                    branch_id: Some("b-racer".into()),
                }],
                secrets: vec![],
            };
            let _ = alembic_control_api::call_unix(
                &self.sock,
                &alembic_control_api::ControlRequest::BranchVolume {
                    volume: "notes".into(),
                    branch_id: "b-racer".into(),
                    intent: state_btrfs::BranchIntent::Commit,
                    workspace: ws_racer,
                    override_grant: None,
                },
            )
            .map_err(|e| e.to_string())?;
            let _ = alembic_control_api::call_unix(
                &self.sock,
                &alembic_control_api::ControlRequest::CommitBranch {
                    volume: "notes".into(),
                    branch_id: "b-racer".into(),
                    declassify: false,
                },
            )
            .map_err(|e| e.to_string())?;
            Ok(RunOutcome {
                exit_code: 0,
                output: String::new(),
            })
        }
    }
    let racer = RacingRunner {
        sock: env.operator_sock.clone(),
    };
    let (conflict_res, _, _) = run_cli_raw(
        &env.operator_sock,
        &[
            "run", "--volume", "notes", "--branch", "b-victim", "--yes", "--", "noop",
        ],
        &racer,
        "",
    );
    match conflict_res {
        Err(CliError::Rpc { message, .. }) => {
            assert!(
                message.contains("alembicctl discard b-victim"),
                "CommitBranch failure error must mention `alembicctl discard b-victim`, got: {message}"
            );
        }
        other => panic!("expected CliError::Rpc on CasConflict, got {other:?}"),
    }
}
