#![forbid(unsafe_code)]

use std::fs;
use std::io::Cursor;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use alembic_control_api::{
    ClientRole, ControlServer, WorkspaceExecOutcome, WorkspaceExecRequest, WorkspaceExecutor,
    current_euid, serve_unix_listener_for_role,
};
use alembic_gatekeeper::EgressClass;
use alembicctl::{CliError, execute};
use serde_json::Value;
use state_btrfs::{DirCopyDriver, StateManager};

const OVERRIDE_SK: [u8; 32] = [0x53; 32];

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestEnv {
    root: PathBuf,
    operator_sock: PathBuf,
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
    let uid = current_euid();
    let server =
        Arc::new(ControlServer::with_uids(state, vec![uid], vec![uid]).with_executor(executor));

    let operator_sock = root.join("control.sock");
    let listener = UnixListener::bind(&operator_sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    TestEnv {
        root,
        operator_sock,
    }
}

struct MockExecutor;

impl WorkspaceExecutor for MockExecutor {
    fn execute(
        &self,
        req: &WorkspaceExecRequest,
    ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
        match req.command.first().map(String::as_str) {
            Some("write") => {
                let rel = req.command.get(1).ok_or_else(|| {
                    alembic_control_api::BackendError::Invalid("missing file".into())
                })?;
                let body = req.command.get(2).ok_or_else(|| {
                    alembic_control_api::BackendError::Invalid("missing body".into())
                })?;
                let target = req.branch_path.join(rel);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
                }
                fs::write(&target, body.as_bytes())
                    .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
                let rootfs_tag = req.rootfs.as_deref().unwrap_or("default").to_string();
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
                let rel = req.command.get(1).ok_or_else(|| {
                    alembic_control_api::BackendError::Invalid("missing file".into())
                })?;
                fs::remove_file(req.branch_path.join(rel))
                    .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
                Ok(WorkspaceExecOutcome {
                    exit_code: 0,
                    output: format!("deleted {rel}\n"),
                })
            }
            Some("crash") => Err(alembic_control_api::BackendError::Internal(
                "simulated microVM crash".to_string(),
            )),
            Some("require-egress") => {
                if req.workspace.egress != EgressClass::None && req.egress_allow.is_empty() {
                    Err(alembic_control_api::BackendError::PolicyDenied(
                        "restricted egress policy has no allowlisted targets (fail closed)".into(),
                    ))
                } else {
                    Ok(WorkspaceExecOutcome {
                        exit_code: 0,
                        output: "ok\n".into(),
                    })
                }
            }
            other => Err(alembic_control_api::BackendError::Invalid(format!(
                "unsupported mock command: {other:?}"
            ))),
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
    assert!(out.contains("Volumes (0):"));

    let (json_out, _) = run_cli(&env.operator_sock, &["--json", "status"], "").unwrap();
    let status_val: Value = serde_json::from_str(&json_out).expect("valid status JSON");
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
            "test-rootfs",
            "--yes",
            "--",
            "write",
            "draft.txt",
            "hello-untrusted\n",
        ],
        "",
    )
    .unwrap();
    assert!(run_taint_out.contains("rootfs=test-rootfs"));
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
    // Typing `d` must unambiguously discard (never declassify).
    let (d_discard_json, d_discard_err) = run_cli(
        &env.operator_sock,
        &[
            "--json",
            "run",
            "--volume",
            "clean",
            "--branch",
            "b-d-discard",
            "--egress",
            "none",
            "--integrity",
            "untrusted",
            "--",
            "write",
            "discard-me.txt",
            "nope\n",
        ],
        "d\n",
    )
    .unwrap();
    assert!(d_discard_err.contains("[Keep (k) / declassify / Discard (d)]"));
    let d_val: Value = serde_json::from_str(&d_discard_json).expect("valid run --json");
    assert_eq!(d_val["outcome"], "discarded");
    assert_eq!(d_val["declassified"], false);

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
    assert!(declass_err.contains("[Keep (k) / declassify / Discard (d)]"));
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
fn end_to_end_override_trust_key_sign_and_admitted_run() {
    let env = spawn_live_server("e2e-override", Arc::new(MockExecutor));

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
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            run_cli(
                &env.operator_sock,
                &[
                    "override",
                    "trust-key",
                    "--signing-key-file",
                    &sk_path.display().to_string(),
                ],
                "",
            ),
            Err(CliError::Usage(_))
        ));
        fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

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
    assert!(matches!(denied_res, Err(CliError::PolicyDeniedPrinted)));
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

    let (final_status, _) = run_cli(&env.operator_sock, &["status"], "").unwrap();
    assert!(final_status.contains(pubkey_hex));

    let hex_sk_path = env.root.join("operator-override.hex");
    let hex_sk: String = OVERRIDE_SK.iter().map(|b| format!("{b:02x}")).collect();
    fs::write(&hex_sk_path, format!("{hex_sk}\n")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hex_sk_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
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
        fn execute(
            &self,
            req: &WorkspaceExecRequest,
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
            fs::write(req.branch_path.join("mine.txt"), b"mine")
                .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
            let mid_commit = alembic_control_api::call_unix(
                &self.sock,
                &alembic_control_api::ControlRequest::CommitBranch {
                    volume: "pub".into(),
                    branch_id: req.branch_id.clone(),
                    declassify: false,
                },
            )
            .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
            match mid_commit {
                alembic_control_api::ControlResponse::Error { code, message, .. }
                    if code == alembic_control_api::ErrorCode::StateError
                        && message.contains("currently mounted") => {}
                other => {
                    return Err(alembic_control_api::BackendError::Internal(format!(
                        "expected live CommitBranch to fail closed, got {other:?}"
                    )));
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
            .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
            let _ = alembic_control_api::call_unix(
                &self.sock,
                &alembic_control_api::ControlRequest::CommitBranch {
                    volume: "pub".into(),
                    branch_id: "b-racer".into(),
                    declassify: false,
                },
            )
            .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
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
    let op_sock = root.join("control.sock");
    let server = Arc::new(
        ControlServer::new(state).with_executor(Arc::new(RacingExecutor {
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
        fn execute(
            &self,
            req: &WorkspaceExecRequest,
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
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
    let server =
        Arc::new(ControlServer::new(state).with_executor(Arc::new(CaptureSecretsExecutor)));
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

#[test]
fn image_pull_and_ls_round_trip() {
    use alembic_control_api::{ImageManager, PulledImageInfo, RemovedImageInfo};

    struct MockImageMgr;
    impl ImageManager for MockImageMgr {
        fn pull(
            &self,
            alias: &str,
            image_ref: &str,
        ) -> Result<PulledImageInfo, alembic_control_api::BackendError> {
            Ok(PulledImageInfo {
                alias: alias.to_string(),
                image_ref: image_ref.to_string(),
                manifest_sha256: "a".repeat(64),
                rootfs_path: "/state/snapshots/oci-1/rootfs".to_string(),
                snapshot_id: "oci-1".to_string(),
                layer_digests: vec!["sha256:l0".into(), "sha256:l1".into()],
                cached_layers_reused: 1,
            })
        }
        fn list(&self) -> Result<Vec<PulledImageInfo>, alembic_control_api::BackendError> {
            Ok(vec![PulledImageInfo {
                alias: "py".to_string(),
                image_ref: "registry.example/python:3.12".to_string(),
                manifest_sha256: "a".repeat(64),
                rootfs_path: "/state/snapshots/oci-1/rootfs".to_string(),
                snapshot_id: "oci-1".to_string(),
                layer_digests: vec!["sha256:l0".into(), "sha256:l1".into()],
                cached_layers_reused: 0,
            }])
        }
        fn remove(
            &self,
            alias: &str,
        ) -> Result<RemovedImageInfo, alembic_control_api::BackendError> {
            Ok(RemovedImageInfo {
                alias: alias.to_string(),
                removed: alias == "py",
                pruned_snapshots: if alias == "py" {
                    vec!["oci-1".into()]
                } else {
                    Vec::new()
                },
            })
        }
    }

    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("alembicctl-img-{}-{seq}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    let op_sock = root.join("control.sock");
    let server = Arc::new(ControlServer::new(state).with_image_manager(Arc::new(MockImageMgr)));
    let listener = UnixListener::bind(&op_sock).unwrap();
    let srv_op = Arc::clone(&server);
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, srv_op, ClientRole::Operator);
    });
    let pl_sock = root.join("planner.sock");
    let pl_listener = UnixListener::bind(&pl_sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(pl_listener, server, ClientRole::Planner);
    });

    let (pull_json, _) = run_cli(
        &op_sock,
        &[
            "--json",
            "image",
            "pull",
            "registry.example/python:3.12",
            "--name",
            "py",
        ],
        "",
    )
    .unwrap();
    let pulled: Value = serde_json::from_str(&pull_json).unwrap();
    assert_eq!(pulled["alias"], "py");
    assert_eq!(pulled["cached_layers_reused"], 1);

    let (ls_out, _) = run_cli(&op_sock, &["image", "ls"], "").unwrap();
    assert!(ls_out.contains("py ref=registry.example/python:3.12 snapshot=oci-1 layers=2"));

    let (rm_json, _) = run_cli(&op_sock, &["--json", "image", "rm", "py"], "").unwrap();
    let removed: Value = serde_json::from_str(&rm_json).unwrap();
    assert_eq!(removed["alias"], "py");
    assert_eq!(removed["removed"], true);
    assert_eq!(removed["pruned_snapshots"][0], "oci-1");

    let (rm_out, _) = run_cli(&op_sock, &["image", "rm", "missing"], "").unwrap();
    assert!(rm_out.contains("not found"));

    let planner_denied = run_cli(&pl_sock, &["image", "rm", "py"], "").unwrap_err();
    assert!(matches!(
        planner_denied,
        CliError::Rpc {
            code: alembic_control_api::ErrorCode::Unauthorized,
            ..
        }
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn volumes_import_diff_secret_cli_and_streaming_run() {
    use alembic_control_api::{SecretManager, SecretSummary};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    struct MemSecrets(Mutex<BTreeMap<String, (String, Vec<u8>)>>);
    impl SecretManager for MemSecrets {
        fn list(&self) -> Result<Vec<SecretSummary>, alembic_control_api::BackendError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .map(|(id, (consumer_id, _))| SecretSummary {
                    id: id.clone(),
                    consumer_id: consumer_id.clone(),
                })
                .collect())
        }
        fn set(
            &self,
            id: &str,
            consumer_id: &str,
            value: &[u8],
        ) -> Result<SecretSummary, alembic_control_api::BackendError> {
            self.0
                .lock()
                .unwrap()
                .insert(id.into(), (consumer_id.into(), value.to_vec()));
            Ok(SecretSummary {
                id: id.into(),
                consumer_id: consumer_id.into(),
            })
        }
        fn remove(&self, id: &str) -> Result<bool, alembic_control_api::BackendError> {
            Ok(self.0.lock().unwrap().remove(id).is_some())
        }
    }

    struct StreamMock;
    impl WorkspaceExecutor for StreamMock {
        fn execute(
            &self,
            req: &WorkspaceExecRequest,
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
            self.execute_streaming(req, &|_| {}, &|_| {})
        }
        fn execute_streaming(
            &self,
            req: &WorkspaceExecRequest,
            _on_vmm_pid: &dyn Fn(u32),
            on_chunk: &dyn Fn(&str),
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
            on_chunk("live-line-1\n");
            on_chunk("live-line-2\n");
            fs::write(req.branch_path.join("hello.txt"), "hello\nWORLD\n").unwrap();
            Ok(WorkspaceExecOutcome {
                exit_code: 0,
                output: format!(
                    "live-line-1\nlive-line-2\nws={} secrets={}\n",
                    req.workspace.id,
                    req.workspace.secrets.join(",")
                ),
            })
        }
    }

    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("alembicctl-m3-{}-{seq}", std::process::id()));
    let seed = root.join("seed");
    fs::create_dir_all(&seed).unwrap();
    fs::write(seed.join("hello.txt"), "hello\nworld\n").unwrap();
    let val_file = root.join("tok.txt");
    fs::write(&val_file, b"from-file-secret").unwrap();

    let state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    let op_sock = root.join("control.sock");
    let server = Arc::new(
        ControlServer::new(state)
            .with_executor(Arc::new(StreamMock))
            .with_secret_manager(Arc::new(MemSecrets(Mutex::new(BTreeMap::new())))),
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
            "work",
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
    let (imp_out, _) = run_cli(
        &op_sock,
        &["volumes", "import", "work", seed.to_str().unwrap()],
        "",
    )
    .unwrap();
    assert!(imp_out.contains("Imported 'work' -> snapshot"));

    // Reject --value on argv so secrets never leak to /proc/<pid>/cmdline.
    assert!(matches!(
        run_cli(
            &op_sock,
            &[
                "secret",
                "set",
                "api",
                "--consumer",
                "agent-1",
                "--value",
                "nope"
            ],
            ""
        ),
        Err(CliError::Usage(_))
    ));

    // Set via stdin and via --value-file, list, and rm.
    let (set1, _) = run_cli(
        &op_sock,
        &["secret", "set", "api-key", "--consumer", "agent-1"],
        "stdin-secret\n",
    )
    .unwrap();
    assert!(set1.contains("Stored secret 'api-key' for consumer 'agent-1'"));
    run_cli(
        &op_sock,
        &[
            "secret",
            "set",
            "file-key",
            "--consumer",
            "agent-1",
            "--value-file",
            val_file.to_str().unwrap(),
        ],
        "",
    )
    .unwrap();
    let (ls_sec, _) = run_cli(&op_sock, &["secret", "list"], "").unwrap();
    assert!(ls_sec.contains("api-key consumer=agent-1"));
    assert!(ls_sec.contains("file-key consumer=agent-1"));
    let (rm_out, _) = run_cli(&op_sock, &["secret", "rm", "file-key"], "").unwrap();
    assert!(rm_out.contains("Removed secret 'file-key'"));

    // Streaming run with reusable --workspace-id + secret + unified diff.
    let (run_out, _) = run_cli(
        &op_sock,
        &[
            "run",
            "--volume",
            "work",
            "--branch",
            "b-diff",
            "--workspace-id",
            "agent-1",
            "--secret",
            "api-key",
            "--no",
            "--",
            "go",
        ],
        "",
    )
    .unwrap();
    // Wait: --no discards branch; verify streaming chunks were emitted and NOT duplicated.
    assert_eq!(run_out.matches("live-line-1").count(), 1);
    assert!(run_out.contains("live-line-2"));

    // Run without discarding to inspect unified diff via `alembicctl diff <branch-id>`.
    let mut stdin_cur = Cursor::new("keep\n");
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let args: Vec<String> = [
        "--socket",
        op_sock.to_str().unwrap(),
        "run",
        "--volume",
        "work",
        "--branch",
        "b-keep",
        "--workspace-id",
        "agent-1",
        "--secret",
        "api-key",
        "--",
        "go",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // Discard/commit flow works; test `diff` on a branch kept open via ControlServer directly.
    execute(&args, &mut stdin_cur, &mut stdout_buf, &mut stderr_buf).unwrap();
    let _ = fs::remove_dir_all(&root);

    // Direct diff subcommand test on a live uncommitted branch.
    let root2 = std::env::temp_dir().join(format!("alembicctl-diff-{}-{seq}", std::process::id()));
    let seed2 = root2.join("seed");
    fs::create_dir_all(&seed2).unwrap();
    fs::write(seed2.join("a.txt"), "old\n").unwrap();
    let mut state2 = StateManager::open(root2.join("state"), DirCopyDriver).unwrap();
    state2
        .init_volume_with_policy(
            "repo",
            state_btrfs::VolumeMode::Branchable,
            alembic_gatekeeper::Sensitivity::Public,
            alembic_gatekeeper::Integrity::Trusted,
        )
        .unwrap();
    let snap = state2.import_dir("repo", &seed2).unwrap();
    let br = state2.branch_rw("repo", &snap, "br-1").unwrap();
    fs::write(br.join("a.txt"), "new\n").unwrap();

    let sock2 = root2.join("control.sock");
    let srv2 = Arc::new(ControlServer::new(state2));
    let l2 = UnixListener::bind(&sock2).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(l2, srv2, ClientRole::Operator);
    });

    let (diff_out, _) = run_cli(&sock2, &["diff", "br-1"], "").unwrap();
    assert!(diff_out.contains("-old"));
    assert!(diff_out.contains("+new"));
    let _ = fs::remove_dir_all(&root2);
}

#[test]
fn cli_rejects_utf8_branch_id_dash_rewind_and_parses_timeout() {
    let args: Vec<String> = ["run", "--volume", "repo", "--timeout", "120", "--", "true"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    match alembicctl::parse_cli(&args).unwrap().command {
        alembicctl::Command::Run(opts) => assert_eq!(opts.timeout_secs, Some(120)),
        other => panic!("expected Command::Run, got {other:?}"),
    }

    let bad_rewind: Vec<String> = ["rewind", "-vol", "snap"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert!(alembicctl::parse_cli(&bad_rewind).is_err());

    let utf8_branch = "é".repeat(40);
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let res = execute(
        &[
            "run".into(),
            "--volume".into(),
            "repo".into(),
            "--branch".into(),
            utf8_branch,
            "--".into(),
            "true".into(),
        ],
        &mut stdin,
        &mut out,
        &mut err,
    );
    assert!(matches!(res, Err(CliError::Usage(_))));
}

#[test]
fn cli_volumes_import_gitignore_excludes_caps_and_export_round_trip() {
    use std::os::unix::fs::PermissionsExt;

    let seq = TEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("alembicctl-impexp-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let src = root.join("src");
    fs::create_dir_all(src.join("keep")).unwrap();
    fs::create_dir_all(src.join("target")).unwrap();
    fs::write(src.join(".gitignore"), "target/\n*.secret\n!keep.secret\n").unwrap();
    fs::write(src.join("keep/app.txt"), b"hello-world\n").unwrap();
    fs::write(src.join("keep/skip.secret"), b"nope").unwrap();
    fs::write(src.join("keep/keep.secret"), b"yes").unwrap();
    fs::write(src.join("target/bin"), b"ignored").unwrap();
    fs::write(src.join("cli-skip.tmp"), b"skip-me").unwrap();

    let state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    let srv = Arc::new(ControlServer::new(state));
    let sock = root.join("control.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, srv, ClientRole::Operator);
    });

    run_cli(
        &sock,
        &[
            "volumes",
            "init",
            "proj",
            "--sensitivity",
            "public",
            "--integrity",
            "trusted",
        ],
        "",
    )
    .unwrap();

    // Respect .gitignore and --exclude.
    let (imp_json, _) = run_cli(
        &sock,
        &[
            "--json",
            "volumes",
            "import",
            "proj",
            src.to_str().unwrap(),
            "--exclude",
            "*.tmp",
        ],
        "",
    )
    .unwrap();
    let imp_val: Value = serde_json::from_str(&imp_json).unwrap();
    let snap1 = imp_val["snapshot"].as_str().unwrap().to_string();

    // Export snap1 to new directory and verify contents.
    let exp1 = root.join("exp1");
    run_cli(
        &sock,
        &[
            "volumes",
            "export",
            "proj",
            exp1.to_str().unwrap(),
            "--snapshot",
            &snap1,
        ],
        "",
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(exp1.join("keep/app.txt")).unwrap(),
        "hello-world\n"
    );
    assert_eq!(
        fs::read_to_string(exp1.join("keep/keep.secret")).unwrap(),
        "yes"
    );
    assert!(!exp1.join("keep/skip.secret").exists());
    assert!(!exp1.join("target").exists());
    assert!(!exp1.join("cli-skip.tmp").exists());

    // Non-empty destination and symlink destination must fail closed.
    assert!(matches!(
        run_cli(
            &sock,
            &["volumes", "export", "proj", exp1.to_str().unwrap()],
            ""
        ),
        Err(CliError::Usage(_))
    ));
    let sym_dest = root.join("sym-dest");
    std::os::unix::fs::symlink(&exp1, &sym_dest).unwrap();
    assert!(matches!(
        run_cli(
            &sock,
            &["volumes", "export", "proj", sym_dest.to_str().unwrap()],
            ""
        ),
        Err(CliError::Usage(_))
    ));

    // --no-gitignore includes target/ and skip.secret.
    let (imp2_json, _) = run_cli(
        &sock,
        &[
            "--json",
            "volumes",
            "import",
            "proj",
            src.to_str().unwrap(),
            "--no-gitignore",
        ],
        "",
    )
    .unwrap();
    let imp2_val: Value = serde_json::from_str(&imp2_json).unwrap();
    let snap2 = imp2_val["snapshot"].as_str().unwrap().to_string();
    let exp2 = root.join("exp2");
    run_cli(
        &sock,
        &[
            "volumes",
            "export",
            "proj",
            exp2.to_str().unwrap(),
            "--snapshot",
            &snap2,
        ],
        "",
    )
    .unwrap();
    assert!(exp2.join("target/bin").exists());
    assert!(exp2.join("keep/skip.secret").exists());

    // --max-bytes / --max-entries reject oversized imports.
    assert!(
        run_cli(
            &sock,
            &[
                "volumes",
                "import",
                "proj",
                src.to_str().unwrap(),
                "--max-bytes",
                "4"
            ],
            ""
        )
        .is_err()
    );
    assert!(
        run_cli(
            &sock,
            &[
                "volumes",
                "import",
                "proj",
                src.to_str().unwrap(),
                "--max-entries",
                "1"
            ],
            ""
        )
        .is_err()
    );

    // Hostile escaping symlink rejected client-side before sending.
    let bad = root.join("bad");
    fs::create_dir_all(&bad).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", bad.join("evil")).unwrap();
    assert!(matches!(
        run_cli(
            &sock,
            &["volumes", "import", "proj", bad.to_str().unwrap()],
            ""
        ),
        Err(CliError::PolicyDenied(_))
    ));

    // Raw host path rejected for --rootfs.
    assert!(matches!(
        run_cli(
            &sock,
            &[
                "run",
                "--volume",
                "proj",
                "--rootfs",
                "/opt/raw-path",
                "--",
                "true"
            ],
            ""
        ),
        Err(CliError::Usage(_))
    ));

    // Mode sanity check: exported dir is readable/writable by caller.
    assert_eq!(
        fs::metadata(exp1.join("keep"))
            .unwrap()
            .permissions()
            .mode()
            & 0o700,
        0o700
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_cli_validates_flags_and_streams_io() {
    use alembic_control_api::{
        AgentIoEvent, AgentSessionExecutor, AgentSessionOutcome, AgentSessionRequest,
        SpawnPlannerListenerFn,
    };
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;

    struct EchoAgent;
    impl AgentSessionExecutor for EchoAgent {
        fn run_agent_session(
            &self,
            req: &AgentSessionRequest,
            input_rx: mpsc::Receiver<AgentIoEvent>,
            on_output: &(dyn Fn(&[u8]) -> bool + Sync),
            _cancel: Arc<AtomicBool>,
            _spawn_planner_listener: SpawnPlannerListenerFn,
        ) -> Result<AgentSessionOutcome, alembic_control_api::BackendError> {
            assert_eq!(req.volumes, vec!["repo"]);
            assert_eq!(req.rootfs, "py-oci");
            assert_eq!(req.command, vec!["python3", "-c", "print(1)"]);
            if let Ok(AgentIoEvent::Input(bytes)) =
                input_rx.recv_timeout(std::time::Duration::from_secs(2))
            {
                let _ = on_output(&bytes);
            }
            let _ = on_output(b"OK\n");
            Ok(AgentSessionOutcome {
                exit_code: 0,
                timed_out: false,
            })
        }
    }

    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("alembicctl-agent-{}-{seq}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    let sock = root.join("control.sock");
    let server = Arc::new(ControlServer::new(state).with_agent_executor(Arc::new(EchoAgent)));
    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    run_cli(&sock, &["volumes", "init", "repo"], "").unwrap();

    // Reject missing volume, raw path rootfs, and unrestricted egress.
    assert!(matches!(
        run_cli(&sock, &["agent", "--rootfs", "py-oci"], ""),
        Err(CliError::Usage(_))
    ));
    assert!(matches!(
        run_cli(
            &sock,
            &["agent", "--volume", "repo", "--rootfs", "/raw/path"],
            ""
        ),
        Err(CliError::Usage(_))
    ));
    assert!(matches!(
        run_cli(
            &sock,
            &[
                "agent",
                "--volume",
                "repo",
                "--rootfs",
                "py-oci",
                "--egress",
                "unrestricted"
            ],
            ""
        ),
        Err(CliError::Usage(_))
    ));

    let out = run_cli(
        &sock,
        &[
            "agent", "--volume", "repo", "--rootfs", "py-oci", "--ttl", "30", "--", "python3",
            "-c", "print(1)",
        ],
        "hi ",
    )
    .unwrap();
    assert_eq!(out.0, "hi OK\n\x1b[0m\x1b[?25h\x1b[?1049l\x1b[?2004l");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn commit_cmd_and_run_diff_terminal_sanitization() {
    use alembic_control_api::{ControlRequest, ControlResponse, ControlResult};
    use alembic_gatekeeper::{Integrity, MountIntent, MountSpec, WorkspaceReq};
    use state_btrfs::BranchIntent;

    struct DirtyOutputExec;
    impl WorkspaceExecutor for DirtyOutputExec {
        fn execute(
            &self,
            req: &WorkspaceExecRequest,
        ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
            fs::write(
                req.branch_path.join("note.txt"),
                "ok\x1b]52;c;ZXZpbA==\x07\x1b[3J\x1b[32mclean\x1b[0m\n",
            )
            .unwrap();
            Ok(WorkspaceExecOutcome {
                exit_code: 0,
                output: "hi\x1b]52;c;ZXZpbA==\x07\x1bP1$r\x1b\\\x1b[32mSAFE\x1b[0m\n".into(),
            })
        }
    }

    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("alembicctl-commit-{}-{seq}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    let sock = root.join("control.sock");
    let server = Arc::new(ControlServer::new(state).with_executor(Arc::new(DirtyOutputExec)));
    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    run_cli(
        &sock,
        &[
            "volumes",
            "init",
            "repo",
            "--sensitivity",
            "sensitive",
            "--integrity",
            "trusted",
        ],
        "",
    )
    .unwrap();

    // Run without committing so we can inspect sanitized diff then commit via `alembicctl commit`.
    let (run_out, _) = run_cli(
        &sock,
        &[
            "run", "--volume", "repo", "--branch", "b-term", "--no", "--", "true",
        ],
        "",
    )
    .unwrap();
    assert!(run_out.contains("\x1b[32mSAFE\x1b[0m"));
    assert!(!run_out.contains("ZXZpbA=="));
    assert!(!run_out.contains("\x1bP1$r"));

    // Create a commit-intent branch directly to test `alembicctl diff` and `alembicctl commit`.
    let br_resp = alembic_control_api::call_unix(
        &sock,
        &ControlRequest::BranchVolume {
            volume: "repo".into(),
            branch_id: "b-commit".into(),
            intent: BranchIntent::Commit,
            workspace: WorkspaceReq {
                id: "ws-dirty".into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "repo".into(),
                    intent: MountIntent::BranchCommit,
                    branch_id: Some("b-commit".into()),
                }],
                secrets: vec![],
            },
            override_grant: None,
        },
    )
    .unwrap();
    let br_path = match br_resp {
        ControlResponse::Ok {
            result: ControlResult::BranchVolume { path, .. },
        } => PathBuf::from(path),
        other => panic!("unexpected branch resp: {other:?}"),
    };
    fs::write(
        br_path.join("evil.txt"),
        "a\x1b]52;c;ZXZpbA==\x07\x1b[3Jb\n",
    )
    .unwrap();

    let (diff_out, _) = run_cli(&sock, &["diff", "b-commit"], "").unwrap();
    assert!(!diff_out.contains("ZXZpbA=="));
    assert!(!diff_out.contains("\x1b[3J"));
    assert!(diff_out.contains("ab"));

    let (commit_out, _) =
        run_cli(&sock, &["commit", "repo", "b-commit", "--declassify"], "").unwrap();
    assert!(commit_out.contains("Committed branch 'b-commit'"));
    assert!(commit_out.contains("tainted=false"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn import_export_round_trips_safe_relative_symlinks_and_rejects_escapes() {
    use alembic_control_api::{ControlResponse, ControlResult};
    use alembic_gatekeeper::{Integrity, Sensitivity};
    use state_btrfs::VolumeMode;

    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("alembicctl-sym-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("src/docs")).unwrap();
    fs::write(root.join("src/README.md"), b"hello symlink\n").unwrap();
    std::os::unix::fs::symlink("../README.md", root.join("src/docs/README.md")).unwrap();
    std::os::unix::fs::symlink("docs/README.md", root.join("src/latest.md")).unwrap();

    let mut state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    state
        .init_volume_with_policy(
            "repo",
            VolumeMode::Branchable,
            Sensitivity::Public,
            Integrity::Trusted,
        )
        .unwrap();
    let sock = root.join("control.sock");
    let server = Arc::new(ControlServer::new(state));
    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    run_cli(
        &sock,
        &[
            "volumes",
            "import",
            "repo",
            root.join("src").to_str().unwrap(),
        ],
        "",
    )
    .unwrap();

    let dest = root.join("exported");
    run_cli(
        &sock,
        &["volumes", "export", "repo", dest.to_str().unwrap()],
        "",
    )
    .unwrap();
    assert_eq!(
        fs::read_link(dest.join("docs/README.md")).unwrap(),
        PathBuf::from("../README.md")
    );
    assert_eq!(
        fs::read_link(dest.join("latest.md")).unwrap(),
        PathBuf::from("docs/README.md")
    );
    assert_eq!(
        fs::read(dest.join("README.md")).unwrap(),
        b"hello symlink\n"
    );

    // Hostile absolute and escaping symlinks are rejected on import.
    let bad_src = root.join("bad-src");
    fs::create_dir_all(bad_src.join("sub")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", bad_src.join("abs")).unwrap();
    assert!(matches!(
        run_cli(
            &sock,
            &["volumes", "import", "repo", bad_src.to_str().unwrap()],
            ""
        ),
        Err(CliError::PolicyDenied(_))
    ));
    let _ = fs::remove_file(bad_src.join("abs"));
    std::os::unix::fs::symlink("../../etc/passwd", bad_src.join("sub/esc")).unwrap();
    assert!(matches!(
        run_cli(
            &sock,
            &["volumes", "import", "repo", bad_src.to_str().unwrap()],
            ""
        ),
        Err(CliError::PolicyDenied(_))
    ));

    // Malicious server emitting chained relative symlink escape must fail & roll back export dir.
    let evil_sock = root.join("evil.sock");
    let evil_listener = UnixListener::bind(&evil_sock).unwrap();
    thread::spawn(move || {
        let (mut stream, _) = evil_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = std::io::Read::read(&mut stream, &mut buf);
        for resp in [
            ControlResponse::ExportDir {
                path: "a".into(),
                mode: 0o755,
            },
            ControlResponse::ExportSymlink {
                path: "a/up".into(),
                target: "..".into(),
            },
            ControlResponse::ExportSymlink {
                path: "esc".into(),
                target: "a/up/../../etc/passwd".into(),
            },
            ControlResponse::Ok {
                result: ControlResult::ExportVolume {
                    volume: "repo".into(),
                    snapshot: "s0".into(),
                    entries: 3,
                    bytes: 0,
                },
            },
        ] {
            let mut line = serde_json::to_vec(&resp).unwrap();
            line.push(b'\n');
            let _ = std::io::Write::write_all(&mut stream, &line);
        }
    });
    let evil_dest = root.join("evil-export");
    assert!(matches!(
        run_cli(
            &evil_sock,
            &["volumes", "export", "repo", evil_dest.to_str().unwrap()],
            ""
        ),
        Err(CliError::PolicyDenied(_))
    ));
    assert!(!evil_dest.exists(), "export rollback must remove dest_dir");

    let _ = fs::remove_dir_all(&root);
}
