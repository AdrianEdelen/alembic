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
use alembic_control_api::{
    ClientRole, ControlServer, WorkspaceExecOutcome, WorkspaceExecRequest, WorkspaceExecutor,
    current_euid, serve_unix_listener_for_role,
};
use alembic_gatekeeper::EgressClass;
use alembicctl::{CliError, execute};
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

fn spawn_live_server(label: &str, executor: Arc<dyn WorkspaceExecutor>) -> TestEnv {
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
    let server = Arc::new(
        ControlServer::with_config(
            state,
            boot,
            state_root.clone(),
            boot_vk,
            vec![uid],
            vec![uid],
        )
        .with_executor(executor),
    );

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

struct MockExecutor;

impl WorkspaceExecutor for MockExecutor {
    fn execute(&self, req: &WorkspaceExecRequest) -> Result<WorkspaceExecOutcome, String> {
        match req.command.first().map(String::as_str) {
            Some("write") => {
                let rel = req.command.get(1).ok_or("missing file")?;
                let body = req.command.get(2).ok_or("missing body")?;
                let target = req.branch_path.join(rel);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&target, body.as_bytes()).map_err(|e| e.to_string())?;
                let rootfs_tag = req
                    .rootfs
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "default".to_string());
                let egress_tag = req
                    .egress_allow
                    .iter()
                    .map(|t| format!("{}:{}", t.host, t.port))
                    .collect::<Vec<_>>()
                    .join(",");
                Ok(WorkspaceExecOutcome {
                    exit_code: 0,
                    output: format!(
                        "wrote {rel} (rootfs={rootfs_tag}, egress_allow={egress_tag})\n"
                    ),
                })
            }
            Some("delete") => {
                let rel = req.command.get(1).ok_or("missing file")?;
                fs::remove_file(req.branch_path.join(rel)).map_err(|e| e.to_string())?;
                Ok(WorkspaceExecOutcome {
                    exit_code: 0,
                    output: format!("deleted {rel}\n"),
                })
            }
            Some("crash") => Err("simulated microVM crash".to_string()),
            Some("require-egress") => {
                if req.workspace.egress != EgressClass::None && req.egress_allow.is_empty() {
                    Err("restricted egress policy has no allowlisted targets (fail closed)".into())
                } else {
                    Ok(WorkspaceExecOutcome {
                        exit_code: 0,
                        output: "ok\n".into(),
                    })
                }
            }
            other => Err(format!("unsupported mock command: {other:?}")),
        }
    }
}

fn run_cli(sock: &Path, extra: &[&str], stdin_text: &str) -> Result<(String, String), CliError> {
    let mut args = vec!["--socket".to_string(), sock.display().to_string()];
    args.extend(extra.iter().map(|s| (*s).to_string()));
    let mut stdin = Cursor::new(stdin_text.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    execute(&args, &mut stdin, &mut stdout, &mut stderr)?;
    Ok((
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    ))
}

fn run_cli_raw(
    sock: &Path,
    extra: &[&str],
    stdin_text: &str,
) -> (Result<(), CliError>, String, String) {
    let mut args = vec!["--socket".to_string(), sock.display().to_string()];
    args.extend(extra.iter().map(|s| (*s).to_string()));
    let mut stdin = Cursor::new(stdin_text.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let res = execute(&args, &mut stdin, &mut stdout, &mut stderr);
    (
        res,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn end_to_end_cli_status_volumes_label_run_taint_declassify_discard_and_rewind() {
    let env = spawn_live_server("e2e-main", Arc::new(MockExecutor));

    let (out, _) = run_cli(&env.operator_sock, &["status"], "").unwrap();
    assert!(out.contains("Boot: slot=a gen=gen-1 (v1, sv=2) min_sv=2"));
    assert!(out.contains("Volumes (0):"));

    let (json_out, _) = run_cli(&env.operator_sock, &["--json", "status"], "").unwrap();
    let status_val: Value = serde_json::from_str(&json_out).expect("valid status JSON");
    assert_eq!(status_val["boot"]["active_slot"], "a");
    assert_eq!(status_val["volumes"].as_array().unwrap().len(), 0);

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
        "",
    )
    .unwrap();
    let init2_val: Value = serde_json::from_str(&init2_json).expect("valid volumes init JSON");
    assert_eq!(init2_val["volume"]["name"], "clean");
    assert_eq!(init2_val["volume"]["head"], "clean-s0");
    assert_eq!(init2_val["sensitivity"], "sensitive");
    assert_eq!(init2_val["integrity"], "trusted");

    let (vols_out, _) = run_cli(&env.operator_sock, &["volumes"], "").unwrap();
    assert!(vols_out.contains("docs [mode=branchable head=docs-s0"));
    assert!(vols_out.contains("snap docs-s0"));

    let (vols_json, _) = run_cli(&env.operator_sock, &["volumes", "--json"], "").unwrap();
    let vols_val: Value = serde_json::from_str(&vols_json).expect("valid volumes JSON");
    assert_eq!(vols_val["volumes"].as_array().unwrap().len(), 2);

    // Run Keep + automatic taint preservation (untrusted workspace without --declassify)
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
        "",
    )
    .unwrap();
    assert!(run_taint_out.contains("rootfs=/opt/test-rootfs"));
    assert!(run_taint_out.contains("+ draft.txt"));
    assert!(run_taint_out.contains("taint preserved"));
    assert!(run_taint_out.contains("integrity=untrusted"));

    let (post_taint_json, _) = run_cli(&env.operator_sock, &["status", "--json"], "").unwrap();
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

    // Run Keep + interactive `declassify\n` choice after diff (no blind pre-run --declassify)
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
            "--",
            "write",
            "reviewed.txt",
            "human-reviewed\n",
        ],
        "declassify\n",
    )
    .unwrap();
    assert!(declass_err.contains("[Keep / Declassify / Discard]"));
    let declass_val: Value = serde_json::from_str(&declass_json).expect("valid run --json");
    assert_eq!(declass_val["outcome"], "committed");
    assert_eq!(declass_val["tainted"], false);
    assert_eq!(declass_val["declassified"], true);
    assert_eq!(declass_val["diff"][0]["path"], "reviewed.txt");
    assert_eq!(declass_val["diff"][0]["kind"], "added");

    let (post_declass_json, _) = run_cli(&env.operator_sock, &["status", "--json"], "").unwrap();
    let post_declass: Value = serde_json::from_str(&post_declass_json).unwrap();
    let clean_vol = post_declass["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "clean")
        .unwrap();
    assert_eq!(clean_vol["integrity"], "trusted");

    // Run Discard via `--no`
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
        "",
    )
    .unwrap();
    let discard_val: Value = serde_json::from_str(&discard_json).expect("valid discard JSON");
    assert_eq!(discard_val["outcome"], "discarded");
    assert_eq!(discard_val["diff"][0]["path"], "throwaway.txt");

    // Server-side executor failure cleans up branch automatically
    let (fail_res, _, _) = run_cli_raw(
        &env.operator_sock,
        &[
            "run", "--volume", "clean", "--branch", "b-crash", "--yes", "--", "crash",
        ],
        "",
    );
    assert!(matches!(fail_res, Err(CliError::Rpc { .. })));

    let (after_crash_json, _) = run_cli(&env.operator_sock, &["status", "--json"], "").unwrap();
    let after_crash: Value = serde_json::from_str(&after_crash_json).unwrap();
    assert_eq!(
        after_crash["branches"].as_array().unwrap().len(),
        0,
        "failed executor must discard branch cleanly"
    );

    // Label + rewind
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
        "",
    )
    .unwrap();
    let label_val: Value = serde_json::from_str(&label_json).expect("valid label JSON");
    assert_eq!(label_val["volume"], "docs");
    assert_eq!(label_val["sensitivity"], "public");
    assert_eq!(label_val["integrity"], "trusted");

    // Operator --egress-allow forwards target list to daemon
    let (allow_out, _) = run_cli(
        &env.operator_sock,
        &[
            "run",
            "--volume",
            "docs",
            "--branch",
            "b-allow",
            "--egress",
            "restricted:api",
            "--egress-allow",
            "api.example:443",
            "--no",
            "--",
            "write",
            "api.txt",
            "ok\n",
        ],
        "",
    )
    .unwrap();
    assert!(allow_out.contains("egress_allow=api.example:443"));

    let (rewind_out, _) = run_cli(&env.operator_sock, &["rewind", "docs", "docs-s0"], "").unwrap();
    assert!(rewind_out.contains("Rewound volume 'docs' HEAD to 'docs-s0'"));

    let (rewind_json, _) = run_cli(
        &env.operator_sock,
        &["rewind", "docs", &tainted_snap, "--json"],
        "",
    )
    .unwrap();
    let rewind_val: Value = serde_json::from_str(&rewind_json).expect("valid rewind JSON");
    assert_eq!(rewind_val["volume"]["head"], tainted_snap);
}

#[test]
fn end_to_end_override_trust_key_sign_and_admitted_run_plus_update_stage_and_confirm() {
    let env = spawn_live_server("e2e-override-update", Arc::new(MockExecutor));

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
        "",
    )
    .unwrap();

    let sk_path = env.root.join("operator-override.key");
    fs::write(&sk_path, OVERRIDE_SK).unwrap();

    let (trust_json, _) = run_cli(
        &env.operator_sock,
        &[
            "override",
            "trust-key",
            "--signing-key-file",
            &sk_path.display().to_string(),
            "--json",
        ],
        "",
    )
    .unwrap();
    let trust_val: Value = serde_json::from_str(&trust_json).expect("valid trust-key JSON");
    let pubkey_hex = trust_val["pubkey_hex"].as_str().unwrap();
    assert_eq!(pubkey_hex.len(), 64);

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
        "",
    );
    assert!(matches!(denied_res, Err(CliError::PolicyDenied(_))));
    let denied_val: Value = serde_json::from_str(&denied_stdout).expect("valid denied JSON");
    assert_eq!(denied_val["outcome"], "denied");
    let spec_hash = denied_val["spec_hash"].as_str().expect("spec_hash present");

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
        "",
    )
    .unwrap();
    let sign_val: Value = serde_json::from_str(&sign_json).expect("valid sign JSON");
    assert_eq!(sign_val["grant"]["signer_pubkey_hex"], pubkey_hex);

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
        "",
    )
    .unwrap();
    let admitted_val: Value = serde_json::from_str(&admitted_json).expect("valid admitted JSON");
    assert_eq!(admitted_val["outcome"], "committed");
    assert_eq!(admitted_val["tainted"], true);
    assert_eq!(admitted_val["diff"][0]["path"], "exfil.txt");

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
        "",
    )
    .unwrap();
    let stage_val: Value = serde_json::from_str(&stage_json).expect("valid stage JSON");
    assert_eq!(stage_val["boot"]["active_slot"], "a");
    assert_eq!(stage_val["boot"]["pending_slot"], "b");
    assert!(env.state_root.join("slots/b/gen").exists());

    let (confirm_json, _) = run_cli(
        &env.operator_sock,
        &["update", "confirm", "--slot", "b", "--json"],
        "",
    )
    .unwrap();
    let confirm_val: Value = serde_json::from_str(&confirm_json).expect("valid confirm JSON");
    assert_eq!(confirm_val["boot"]["active_slot"], "b");
    assert_eq!(confirm_val["boot"]["min_security_version"], 4);

    let (final_status, _) = run_cli(&env.operator_sock, &["status"], "").unwrap();
    assert!(final_status.contains("Boot: slot=b gen=gen-2 (v2, sv=4) min_sv=4"));
    assert!(final_status.contains(pubkey_hex));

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
        "",
    )
    .unwrap();
    let stdout_grant_val: Value = serde_json::from_str(&stdout_grant).unwrap();
    assert_eq!(stdout_grant_val["signer_pubkey_hex"], pubkey_hex);

    let (trust_hex_out, _) = run_cli(
        &env.operator_sock,
        &["override", "trust-key", "--pubkey-hex", pubkey_hex],
        "",
    )
    .unwrap();
    assert!(trust_hex_out.contains(pubkey_hex));
}

#[test]
fn server_side_egress_fail_closed_and_cas_conflict_recovery() {
    let env = spawn_live_server("egress-and-cas", Arc::new(MockExecutor));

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
            "require-egress",
        ],
        "",
    );
    assert!(
        matches!(res, Err(CliError::PolicyDenied(_))),
        "expected PolicyDenied when daemon has no allowlist targets, got {res:?}"
    );
    let (status_json, _) = run_cli(&env.operator_sock, &["status", "--json"], "").unwrap();
    let status_val: Value = serde_json::from_str(&status_json).unwrap();
    assert_eq!(status_val["branches"].as_array().unwrap().len(), 0);

    // Concurrent CommitBranch CAS conflict during `alembicctl run` mentions `alembicctl discard`.
    struct RacingExecutor {
        sock: PathBuf,
    }
    impl WorkspaceExecutor for RacingExecutor {
        fn execute(&self, req: &WorkspaceExecRequest) -> Result<WorkspaceExecOutcome, String> {
            fs::write(req.branch_path.join("mine.txt"), b"mine").map_err(|e| e.to_string())?;
            let mid_commit = alembic_control_api::call_unix(
                &self.sock,
                &alembic_control_api::ControlRequest::CommitBranch {
                    volume: "pub".into(),
                    branch_id: req.branch_id.clone(),
                    declassify: false,
                },
            )
            .map_err(|e| e.to_string())?;
            match mid_commit {
                alembic_control_api::ControlResponse::Error { code, message, .. }
                    if code == alembic_control_api::ErrorCode::StateError
                        && message.contains("currently mounted") => {}
                other => {
                    return Err(format!(
                        "expected live CommitBranch to fail closed, got {other:?}"
                    ));
                }
            }
            let ws_racer = alembic_gatekeeper::WorkspaceReq {
                id: "ws-racer".into(),
                integrity: alembic_gatekeeper::Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![alembic_gatekeeper::MountSpec {
                    volume_id: "pub".into(),
                    intent: alembic_gatekeeper::MountIntent::BranchCommit,
                    branch_id: Some("b-racer".into()),
                }],
                secrets: vec![],
            };
            let _ = alembic_control_api::call_unix(
                &self.sock,
                &alembic_control_api::ControlRequest::BranchVolume {
                    volume: "pub".into(),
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
                    volume: "pub".into(),
                    branch_id: "b-racer".into(),
                    declassify: false,
                },
            )
            .map_err(|e| e.to_string())?;
            Ok(WorkspaceExecOutcome {
                exit_code: 0,
                output: String::new(),
            })
        }
    }

    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("alembicctl-race-{}-{seq}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let state_root = root.join("state");
    let state = StateManager::open(&state_root, DirCopyDriver).unwrap();
    let boot = BootStore::new(state_root.join("boot_state.json"));
    let op_sock = root.join("control.sock");
    let server = Arc::new(
        ControlServer::with_config(
            state,
            boot,
            state_root,
            verifying_key_from_signing_key(&BOOT_SK),
            vec![current_euid()],
            vec![current_euid()],
        )
        .with_executor(Arc::new(RacingExecutor {
            sock: op_sock.clone(),
        })),
    );
    let listener = UnixListener::bind(&op_sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    run_cli(
        &op_sock,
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
        "",
    )
    .unwrap();

    let (conflict_res, _, _) = run_cli_raw(
        &op_sock,
        &[
            "run", "--volume", "pub", "--branch", "b-victim", "--yes", "--", "noop",
        ],
        "",
    );
    match conflict_res {
        Err(CliError::Rpc { message, .. }) => {
            assert!(
                message.contains("alembicctl discard b-victim"),
                "CommitBranch failure must mention discard command, got: {message}"
            );
        }
        other => panic!("expected CliError::Rpc on CasConflict, got {other:?}"),
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn run_forwards_repeated_secret_flags_and_rejects_empty() {
    struct CaptureSecretsExecutor;
    impl WorkspaceExecutor for CaptureSecretsExecutor {
        fn execute(&self, req: &WorkspaceExecRequest) -> Result<WorkspaceExecOutcome, String> {
            Ok(WorkspaceExecOutcome {
                exit_code: 0,
                output: format!("secrets={}\n", req.workspace.secrets.join(",")),
            })
        }
    }

    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("alembicctl-secrets-{}-{seq}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let state_root = root.join("state");
    let mut state = StateManager::open(&state_root, DirCopyDriver).unwrap();
    state
        .update_policy(|policy| {
            policy.upsert_secret(alembic_gatekeeper::SecretSpec {
                id: "api-token".into(),
            })?;
            policy.upsert_secret(alembic_gatekeeper::SecretSpec {
                id: "db-pass".into(),
            })?;
            Ok(())
        })
        .unwrap();
    let op_sock = root.join("control.sock");
    let server = Arc::new(
        ControlServer::host_only(state, vec![current_euid()], vec![current_euid()])
            .with_executor(Arc::new(CaptureSecretsExecutor)),
    );
    let listener = UnixListener::bind(&op_sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    run_cli(
        &op_sock,
        &[
            "volumes",
            "init",
            "app",
            "--mode",
            "branchable",
            "--sensitivity",
            "public",
            "--integrity",
            "trusted",
        ],
        "",
    )
    .unwrap();

    let (empty_res, _, _) = run_cli_raw(
        &op_sock,
        &[
            "run", "--volume", "app", "--secret", "", "--no", "--", "run",
        ],
        "",
    );
    assert!(matches!(empty_res, Err(CliError::Usage(_))));

    let (undeclared_res, _, _) = run_cli_raw(
        &op_sock,
        &[
            "run", "--volume", "app", "--secret", "nope", "--no", "--", "run",
        ],
        "",
    );
    assert!(matches!(undeclared_res, Err(CliError::PolicyDenied(_))));

    let (out, _) = run_cli(
        &op_sock,
        &[
            "run",
            "--volume",
            "app",
            "--secret",
            "api-token",
            "--secret=db-pass",
            "--no",
            "--",
            "run",
        ],
        "",
    )
    .unwrap();
    assert!(out.contains("secrets=api-token,db-pass"), "got: {out}");
    let _ = fs::remove_dir_all(&root);
}
