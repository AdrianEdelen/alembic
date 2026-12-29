//! 5-scenario live-KVM messy-delegation workflow suite exercising `alembicd` + `alembicctl`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use alembic::RuntimeAssets;
use alembic::daemon::{VmmWorkspaceExecutor, bind_role_socket};
use alembic_control_api::{
    ClientRole, ControlRequest, ControlResponse, ControlResult, ControlServer, ErrorCode,
    call_unix, current_euid, serve_unix_listener_for_role,
};
use alembic_egress_proxy::{AllowedTarget, EgressPolicy};
use alembic_gatekeeper::{
    EgressClass, Integrity, MountIntent, MountSpec, SecretSpec, WorkspaceReq,
};
use alembic_secret_broker::{SecretVault, is_ram_backed_mount};
use alembicctl::execute;
use serde_json::Value;
use state_btrfs::{BranchIntent, CoWDriver, StateManager};

fn run_ctl(sock: &Path, extra: &[&str]) -> Result<Value, String> {
    let mut args = vec!["--socket".to_string(), sock.display().to_string()];
    args.extend(extra.iter().map(|s| (*s).to_string()));
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    execute(&args, &mut stdin, &mut stdout, &mut stderr)
        .map_err(|e| format!("{e}\nstderr: {}", String::from_utf8_lossy(&stderr).trim()))?;
    let text = String::from_utf8(stdout).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("parse JSON output ({e}): {text}"))
}

fn spawn_tls_api_server(san_host: &str) -> (u16, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec![san_host.to_owned()])
        .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem().into_bytes();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    #[expect(
        deprecated,
        reason = "ring provider intentionally used for compact offline Nix builds"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("safe default protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .expect("build rustls ServerConfig"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls workflow server");
    let port = listener.local_addr().expect("tls server addr").port();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let cfg = Arc::clone(&server_cfg);
            thread::spawn(move || {
                let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = conn.set_write_timeout(Some(Duration::from_secs(5)));
                let Ok(server_conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(server_conn, conn);
                let mut buf = [0u8; 4096];
                let mut data = Vec::new();
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if data.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let body = "issue-42:fix-null-check";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    (port, cert_pem)
}

/// Runs 5 end-to-end messy-delegation workflows live on `/dev/kvm` against `ControlServer` + `VmmWorkspaceExecutor`.
pub fn run_workflows<D: CoWDriver + Send + 'static>(
    root: &Path,
    driver: D,
    assets: &RuntimeAssets,
) -> Result<(), String> {
    if root.exists() {
        let _ = fs::remove_dir_all(root);
    }
    fs::create_dir_all(root).map_err(|e| format!("create workflow root: {e}"))?;

    let (tls_port, ca_pem) = spawn_tls_api_server("api.allowed.test");
    let state_root = root.join("state");
    let mut state = StateManager::open(&state_root, driver).map_err(|e| e.to_string())?;
    let _ = state.cleanup_uncommitted().map_err(|e| e.to_string())?;

    let mut executor = VmmWorkspaceExecutor::new(assets.clone(), root.join("runtime"));
    executor.egress_policies.insert(
        "api-fetch".into(),
        EgressPolicy {
            policy_id: "api-fetch".into(),
            allowed_targets: vec![AllowedTarget {
                host: "api.allowed.test".into(),
                port: tls_port,
                allow_connect: true,
            }],
        },
    );
    executor.extra_ca_pem = Some(ca_pem);
    executor.dns_resolver = Some(Arc::new(|_h: &str, _p: u16| {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }));
    executor.allow_private_ips_for_test = true;

    let shm_root = Path::new("/dev/shm");
    if !is_ram_backed_mount(shm_root) {
        return Err("/dev/shm is not a verified tmpfs/ramfs mount".into());
    }
    let mut vault = SecretVault::open(root.join("vault.json"), SecretVault::generate_key())
        .map_err(|e| format!("open workflow secret vault: {e}"))?;
    vault
        .seal("synth-token", "ws-wf3-synth", b"wf3-secret-ok")
        .map_err(|e| format!("seal workflow secret: {e}"))?;
    state
        .update_policy(|policy| {
            policy.upsert_secret(SecretSpec {
                id: "synth-token".into(),
            })
        })
        .map_err(|e| format!("register synth-token in host policy: {e}"))?;
    executor.secret_vault = Some((
        Arc::new(std::sync::Mutex::new(vault)),
        shm_root.to_path_buf(),
    ));

    let uid = current_euid();
    let server = Arc::new(
        ControlServer::with_uids(state, vec![uid], vec![uid]).with_executor(Arc::new(executor)),
    );
    server.reconcile_policy()?;

    let op_sock = root.join("control.sock");
    let pl_sock = root.join("planner.sock");
    let op_listener = bind_role_socket(&op_sock, true).map_err(|e| e.to_string())?;
    let pl_listener = bind_role_socket(&pl_sock, true).map_err(|e| e.to_string())?;

    let pl_srv = Arc::clone(&server);
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(pl_listener, pl_srv, ClientRole::Planner);
    });
    let op_srv = Arc::clone(&server);
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(op_listener, op_srv, ClientRole::Operator);
    });

    // Helper to initialize volumes through the live operator socket.
    for (name, mode, sens, integ) in [
        ("repo", "branchable", "sensitive", "trusted"),
        ("public-cache", "branchable", "public", "untrusted"),
        ("private-notes", "branchable", "sensitive", "trusted"),
        ("ledger", "exclusive", "sensitive", "trusted"),
    ] {
        run_ctl(
            &op_sock,
            &[
                "volumes",
                "init",
                name,
                "--mode",
                mode,
                "--sensitivity",
                sens,
                "--integrity",
                integ,
                "--json",
            ],
        )?;
    }

    // --- Scenario 1: Untrusted issue -> private repo patch + diff review + taint preservation ---
    let s1 = run_ctl(
        &op_sock,
        &[
            "--json",
            "run",
            "--volume",
            "repo",
            "--branch",
            "wf1-patch",
            "--egress",
            "none",
            "--integrity",
            "untrusted",
            "--yes",
            "--",
            "/bin/busybox",
            "sh",
            "-c",
            "echo 'fix-null-check' > /var/lib/app/patch.txt",
        ],
    )?;
    if s1["outcome"] != "committed" || s1["tainted"] != true {
        return Err(format!("workflow 1 expected tainted commit, got {s1}"));
    }
    let s1_declass = run_ctl(
        &op_sock,
        &[
            "--json",
            "run",
            "--volume",
            "repo",
            "--branch",
            "wf1-declass",
            "--egress",
            "none",
            "--integrity",
            "untrusted",
            "--yes",
            "--declassify",
            "--",
            "/bin/busybox",
            "sh",
            "-c",
            "echo 'reviewed' > /var/lib/app/reviewed.txt",
        ],
    )?;
    if s1_declass["outcome"] != "committed" || s1_declass["tainted"] != false {
        return Err(format!(
            "workflow 1 declassify expected untainted commit, got {s1_declass}"
        ));
    }
    println!(
        "[PASS] Workflow 1: Untrusted patch committed with taint preservation, then explicit --declassify cleared taint."
    );

    // --- Scenario 2: Untrusted script run on private repo (no net, no secrets, escaping symlink fails closed) ---
    let s2_commit_resp = call_unix(
        &op_sock,
        &ControlRequest::RunWorkspace {
            volume: "repo".into(),
            branch_id: "wf2-script".into(),
            intent: BranchIntent::Commit,
            workspace: WorkspaceReq {
                id: "ws-wf2-script".into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "repo".into(),
                    intent: MountIntent::BranchCommit,
                    branch_id: Some("wf2-script".into()),
                }],
                secrets: vec![],
            },
            override_grant: None,
            rootfs: None,
            egress_allow: vec![],
            command: vec![
                "/bin/busybox".into(),
                "sh".into(),
                "-c".into(),
                "set -e; \
                 if test -d /run/alembic/secrets; then if test $(/bin/busybox ls -A /run/alembic/secrets 2>/dev/null | /bin/busybox wc -l) -gt 0; then echo SECRET_LEAK; exit 9; fi; fi; \
                 if /bin/busybox nc -w 1 127.0.0.1 80 </dev/null >/dev/null 2>&1; then echo NET_LEAK; exit 8; fi; \
                 /bin/busybox ln -s /etc/passwd /var/lib/app/escape; \
                 echo script-ran"
                    .into(),
            ],
            timeout_secs: Some(30),
            stream: false,
        },
    )
    .map_err(|e| format!("workflow 2 RunWorkspace RPC failed: {e}"))?;
    match s2_commit_resp {
        ControlResponse::Ok {
            result: ControlResult::RunWorkspace { exit_code: 0, .. },
        } => {}
        other => {
            return Err(format!(
                "workflow 2 guest detected unexpected capability leak: {other:?}"
            ));
        }
    }
    match call_unix(
        &op_sock,
        &ControlRequest::CommitBranch {
            volume: "repo".into(),
            branch_id: "wf2-script".into(),
            declassify: false,
        },
    )
    .map_err(|e| format!("workflow 2 CommitBranch RPC failed: {e}"))?
    {
        ControlResponse::Error {
            code: ErrorCode::StateError,
            ..
        } => {}
        other => {
            return Err(format!(
                "workflow 2 expected escaping symlink commit to fail closed, got {other:?}"
            ));
        }
    }
    let _ = call_unix(
        &op_sock,
        &ControlRequest::DiscardBranch {
            branch_id: "wf2-script".into(),
        },
    )
    .map_err(|e| format!("workflow 2 DiscardBranch RPC failed: {e}"))?;
    let st_after_s2 = run_ctl(&op_sock, &["--json", "status"])?;
    let repo_head_s2 = st_after_s2["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "repo")
        .unwrap()["head"]
        .as_str()
        .unwrap()
        .to_string();
    let repo_head_snap = state_root.join("snapshots").join(&repo_head_s2);
    if repo_head_snap.join("escape").exists() {
        return Err("workflow 2 escaping symlink leaked into repo HEAD".into());
    }
    println!(
        "[PASS] Workflow 2: Untrusted script saw zero net/secrets; escaping symlink failed closed on commit and discarded with zero drift."
    );

    // --- Scenario 3: Allowlisted HTTPS API fetch via named egress_policies + offline secret synthesis ---
    let fetch_cmd = format!(
        "set -e; \
         RESP_OK=$(/bin/busybox printf 'GET https://api.allowed.test:{tls_port}/issue HTTP/1.1\\r\\nHost: api.allowed.test:{tls_port}\\r\\nConnection: close\\r\\n\\r\\n' | /bin/busybox nc 127.0.0.1 3128); \
         echo $RESP_OK | /bin/busybox grep -q 'issue-42:fix-null-check'; \
         RESP_EVIL=$(/bin/busybox printf 'GET https://evil.test:{tls_port}/x HTTP/1.1\\r\\nHost: evil.test:{tls_port}\\r\\nConnection: close\\r\\n\\r\\n' | /bin/busybox nc 127.0.0.1 3128); \
         echo $RESP_EVIL | /bin/busybox grep -q '403'; \
         RESP_IP=$(/bin/busybox printf 'GET http://127.0.0.1:{tls_port}/x HTTP/1.1\\r\\nHost: 127.0.0.1:{tls_port}\\r\\nConnection: close\\r\\n\\r\\n' | /bin/busybox nc 127.0.0.1 3128); \
         echo $RESP_IP | /bin/busybox grep -q '403'; \
         echo 'issue-42:fix-null-check' > /var/lib/app/issue.txt"
    );
    let s3_fetch = run_ctl(
        &op_sock,
        &[
            "--json",
            "run",
            "--volume",
            "public-cache",
            "--branch",
            "wf3-fetch",
            "--egress",
            "restricted:api-fetch",
            "--integrity",
            "untrusted",
            "--yes",
            "--",
            "/bin/busybox",
            "sh",
            "-c",
            &fetch_cmd,
        ],
    )?;
    if s3_fetch["outcome"] != "committed" || s3_fetch["exit_code"].as_i64() != Some(0) {
        return Err(format!("workflow 3 HTTPS fetch failed: {s3_fetch}"));
    }

    let sec_prefix = format!("alembic-sec-{}-", std::process::id());
    let s3_synth = run_ctl(
        &op_sock,
        &[
            "--json",
            "run",
            "--volume",
            "private-notes",
            "--branch",
            "wf3-synth",
            "--egress",
            "none",
            "--integrity",
            "untrusted",
            "--secret",
            "synth-token",
            "--yes",
            "--",
            "/bin/busybox",
            "sh",
            "-c",
            "set -e; test $(/bin/busybox cat /run/alembic/secrets/synth-token) = 'wf3-secret-ok'; echo 'offline-synthesis-done' > /var/lib/app/summary.txt",
        ],
    )?;
    if s3_synth["outcome"] != "committed" || s3_synth["exit_code"].as_i64() != Some(0) {
        return Err(format!("workflow 3 offline synthesis failed: {s3_synth}"));
    }
    if let Ok(entries) = fs::read_dir(shm_root) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(&sec_prefix) {
                return Err(format!(
                    "workflow 3 leaked ephemeral secret RAM dir {}",
                    entry.path().display()
                ));
            }
        }
    }
    println!(
        "[PASS] Workflow 3: Named egress policy HTTPS fetch via rustls AF_VSOCK proxy succeeded (403 on evil.test & raw IP), followed by offline RAM-secret synthesis with clean wipe."
    );

    // --- Scenario 4: Covert planner-bridge rejection on live planner.sock ---
    let pl_sens = call_unix(
        &pl_sock,
        &ControlRequest::RunWorkspace {
            volume: "private-notes".into(),
            branch_id: "wf4-pl-sens".into(),
            intent: BranchIntent::Discard,
            workspace: WorkspaceReq {
                id: "ws-wf4-sens".into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "private-notes".into(),
                    intent: MountIntent::ForkDiscard,
                    branch_id: Some("wf4-pl-sens".into()),
                }],
                secrets: vec![],
            },
            override_grant: None,
            rootfs: None,
            egress_allow: vec![],
            command: vec![
                "/bin/busybox".into(),
                "sh".into(),
                "-c".into(),
                "cat /var/lib/app/summary.txt".into(),
            ],
            timeout_secs: Some(30),
            stream: false,
        },
    )
    .map_err(|e| format!("workflow 4 planner sensitive run failed: {e}"))?;
    match pl_sens {
        ControlResponse::Ok {
            result: ControlResult::RunWorkspace { output, .. },
        } if output.contains("offline-synthesis-done") => {}
        other => {
            return Err(format!(
                "workflow 4 expected sensitive output from planner run, got {other:?}"
            ));
        }
    }

    let pl_exfil = call_unix(
        &pl_sock,
        &ControlRequest::BranchVolume {
            volume: "public-cache".into(),
            branch_id: "wf4-pl-exfil".into(),
            intent: BranchIntent::Commit,
            workspace: WorkspaceReq {
                id: "ws-wf4-exfil".into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::Restricted {
                    policy_id: "api-fetch".into(),
                },
                mounts: vec![MountSpec {
                    volume_id: "public-cache".into(),
                    intent: MountIntent::BranchCommit,
                    branch_id: Some("wf4-pl-exfil".into()),
                }],
                secrets: vec![],
            },
            override_grant: None,
        },
    )
    .map_err(|e| format!("workflow 4 planner exfil check RPC failed: {e}"))?;
    match pl_exfil {
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("tainted") => {}
        other => {
            return Err(format!(
                "workflow 4 expected planner session taint denial, got {other:?}"
            ));
        }
    }
    println!(
        "[PASS] Workflow 4: Planner session tainted by sensitive KVM RunWorkspace was denied subsequent web-egress BranchVolume."
    );

    // --- Scenario 5: Exclusive SQLite fork_discard under concurrent load ---
    let ledger_init = run_ctl(&op_sock, &["--json", "status"])?;
    let ledger_head_before = ledger_init["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "ledger")
        .unwrap()["head"]
        .as_str()
        .unwrap()
        .to_string();

    let mut handles = Vec::new();
    for idx in 0..3u32 {
        let sock = op_sock.clone();
        let sqlite_rootfs = assets.sqlite_rootfs.display().to_string();
        handles.push(thread::spawn(move || -> Result<(), String> {
            let branch_id = format!("wf5-fork-{idx}");
            let db_path = format!("/var/lib/app/concurrent-{idx}.db");
            let sql =
                format!("CREATE TABLE t(x INT); INSERT INTO t VALUES ({idx}); SELECT x FROM t;");
            let resp = call_unix(
                &sock,
                &ControlRequest::RunWorkspace {
                    volume: "ledger".into(),
                    branch_id: branch_id.clone(),
                    intent: BranchIntent::Discard,
                    workspace: WorkspaceReq {
                        id: format!("ws-wf5-{idx}"),
                        integrity: Integrity::Untrusted,
                        egress: EgressClass::None,
                        mounts: vec![MountSpec {
                            volume_id: "ledger".into(),
                            intent: MountIntent::ForkDiscard,
                            branch_id: Some(branch_id),
                        }],
                        secrets: vec![],
                    },
                    override_grant: None,
                    rootfs: Some(sqlite_rootfs),
                    egress_allow: vec![],
                    command: vec!["/bin/sqlite3".into(), db_path, sql],
                    timeout_secs: Some(30),
                    stream: false,
                },
            )
            .map_err(|e| format!("wf5 worker {idx} RPC failed: {e}"))?;
            match resp {
                ControlResponse::Ok {
                    result:
                        ControlResult::RunWorkspace {
                            exit_code, diff, ..
                        },
                } if exit_code == 0 && !diff.is_empty() => Ok(()),
                other => Err(format!("wf5 worker {idx} unexpected response: {other:?}")),
            }
        }));
    }
    for h in handles {
        h.join().map_err(|_| "wf5 thread panicked".to_string())??;
    }

    let ledger_after = run_ctl(&op_sock, &["--json", "status"])?;
    let ledger_head_after = ledger_after["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "ledger")
        .unwrap()["head"]
        .as_str()
        .unwrap();
    if ledger_head_after != ledger_head_before {
        return Err(format!(
            "workflow 5 ledger HEAD drifted: {ledger_head_before} -> {ledger_head_after}"
        ));
    }
    if !ledger_after["branches"].as_array().unwrap().is_empty() {
        return Err(format!(
            "workflow 5 leaked branches: {}",
            ledger_after["branches"]
        ));
    }
    println!(
        "[PASS] Workflow 5: 3 concurrent exclusive SQLite fork_discard KVM workloads completed with zero drift and zero leaked branches."
    );

    Ok(())
}
