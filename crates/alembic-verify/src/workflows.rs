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
use alembic::daemon::{VmmWorkspaceExecutor, bind_role_socket_with_group};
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
                force_tls: false,
                auth_header: None,
            }],
        },
    );
    executor.extra_ca_pem = Some(ca_pem);
    executor
        .allowed_rootfs
        .insert("sqlite".into(), assets.sqlite_rootfs.clone());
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
    let op_listener = bind_role_socket_with_group(&op_sock, None).map_err(|e| e.to_string())?;
    let pl_listener = bind_role_socket_with_group(&pl_sock, None).map_err(|e| e.to_string())?;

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
                    rootfs: Some("sqlite".into()),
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

/// Scenario 6 — End-to-end workstation workflow:
/// host project import -> online Public HTTPS dep hydration -> offline agent task via
/// `alembic-mcp` on `planner.sock` -> unified diff + planner taint proof -> operator diff,
/// discard, tainted commit, and explicit declassified commit.
pub fn run_workstation_dogfooding<D: CoWDriver + Send + 'static>(
    root: &Path,
    driver: D,
    assets: &RuntimeAssets,
) -> Result<(), String> {
    if root.exists() {
        let _ = fs::remove_dir_all(root);
    }
    fs::create_dir_all(root).map_err(|e| format!("create wf6 root: {e}"))?;

    let (tls_port, ca_pem) = spawn_tls_api_server("api.allowed.test");
    let state_root = root.join("state");
    let state = StateManager::open(&state_root, driver).map_err(|e| e.to_string())?;

    let mut executor = VmmWorkspaceExecutor::new(assets.clone(), root.join("runtime"));
    executor.egress_policies.insert(
        "api-fetch".into(),
        EgressPolicy {
            policy_id: "api-fetch".into(),
            allowed_targets: vec![AllowedTarget {
                host: "api.allowed.test".into(),
                port: tls_port,
                allow_connect: true,
                force_tls: false,
                auth_header: None,
            }],
        },
    );
    executor.extra_ca_pem = Some(ca_pem);
    executor
        .allowed_rootfs
        .insert("sqlite".into(), assets.sqlite_rootfs.clone());
    executor.dns_resolver = Some(Arc::new(|_h: &str, _p: u16| {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }));
    executor.allow_private_ips_for_test = true;

    let uid = current_euid();
    let server = Arc::new(
        ControlServer::with_uids(state, vec![uid], vec![uid]).with_executor(Arc::new(executor)),
    );
    let op_sock = root.join("control.sock");
    let pl_sock = root.join("planner.sock");
    let op_listener = bind_role_socket_with_group(&op_sock, None).map_err(|e| e.to_string())?;
    let pl_listener = bind_role_socket_with_group(&pl_sock, None).map_err(|e| e.to_string())?;

    let op_srv = Arc::clone(&server);
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(op_listener, op_srv, ClientRole::Operator);
    });
    let pl_srv = Arc::clone(&server);
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(pl_listener, pl_srv, ClientRole::Planner);
    });

    // Host project directory imported into sensitive+trusted `ws-repo`.
    let host_repo = root.join("host-repo");
    fs::create_dir_all(&host_repo).map_err(|e| e.to_string())?;
    fs::write(host_repo.join("app.py"), "def greet():\n    return 'old'\n")
        .map_err(|e| e.to_string())?;
    fs::write(host_repo.join("README.md"), "# Sample App\n").map_err(|e| e.to_string())?;

    run_ctl(
        &op_sock,
        &[
            "--json",
            "volumes",
            "init",
            "ws-repo",
            "--mode",
            "branchable",
            "--sensitivity",
            "sensitive",
            "--integrity",
            "trusted",
        ],
    )?;
    run_ctl(
        &op_sock,
        &[
            "--json",
            "volumes",
            "import",
            "ws-repo",
            host_repo.to_str().unwrap(),
        ],
    )?;

    // Phase 1: online Public dep hydration over local HTTPS through egress-proxy.
    run_ctl(
        &op_sock,
        &[
            "--json",
            "volumes",
            "init",
            "ws-deps",
            "--mode",
            "branchable",
            "--sensitivity",
            "public",
            "--integrity",
            "untrusted",
        ],
    )?;
    let dep_cmd = format!(
        "set -e; \
         RESP=$(/bin/busybox printf 'GET https://api.allowed.test:{tls_port}/dep HTTP/1.1\\r\\nHost: api.allowed.test:{tls_port}\\r\\nConnection: close\\r\\n\\r\\n' | /bin/busybox nc 127.0.0.1 3128); \
         echo $RESP | /bin/busybox grep -q 'issue-42:fix-null-check'; \
         echo 'issue-42:fix-null-check' > /var/lib/app/dep.txt"
    );
    let dep_run = run_ctl(
        &op_sock,
        &[
            "--json",
            "run",
            "--volume",
            "ws-deps",
            "--egress",
            "restricted:api-fetch",
            "--yes",
            "--",
            "/bin/busybox",
            "sh",
            "-c",
            &dep_cmd,
        ],
    )?;
    if dep_run["outcome"] != "committed" {
        return Err(format!("wf6 dep hydrate did not commit: {dep_run}"));
    }

    // Phase 2: offline agent task via `alembic-mcp` on `planner.sock`.
    let mcp_cmds = [
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "run_sandboxed",
                "arguments": {
                    "volume": "ws-repo",
                    "branch_id": "wf6-agent",
                    "intent": "commit",
                    "egress": "none",
                    "command": [
                        "/bin/busybox", "sh", "-c",
                        "sed -i 's/old/new/' /var/lib/app/app.py && echo patched-by-mcp"
                    ]
                }
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "diff_branch",
                "arguments": { "branch_id": "wf6-agent" }
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "run_sandboxed",
                "arguments": {
                    "volume": "ws-deps",
                    "branch_id": "wf6-exfil",
                    "egress": "restricted:api-fetch",
                    "command": ["/bin/busybox", "echo", "should-fail"]
                }
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "run_sandboxed",
                "arguments": {
                    "volume": "ws-repo",
                    "branch_id": "wf6-throwaway",
                    "intent": "commit",
                    "egress": "none",
                    "command": ["/bin/busybox", "sh", "-c", "echo trash > /var/lib/app/trash.txt"]
                }
            }
        }),
    ];
    let mut mcp_in = String::new();
    for c in &mcp_cmds {
        mcp_in.push_str(&c.to_string());
        mcp_in.push('\n');
    }
    let mut mcp_out = Vec::new();
    alembic_mcp::serve_stdio(&pl_sock, Cursor::new(mcp_in), &mut mcp_out)
        .map_err(|e| format!("wf6 alembic-mcp stdio error: {e}"))?;
    let mcp_lines: Vec<Value> = String::from_utf8(mcp_out)
        .map_err(|e| e.to_string())?
        .lines()
        .map(|l| serde_json::from_str(l).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    if mcp_lines.len() != 4 {
        return Err(format!("wf6 expected 4 MCP responses, got {mcp_lines:?}"));
    }
    if mcp_lines[0]["result"]["isError"] != false
        || mcp_lines[1]["result"]["isError"] != false
        || !mcp_lines[1]["result"]["structuredContent"]["patch"]
            .as_str()
            .unwrap_or("")
            .contains("+    return 'new'")
    {
        return Err(format!("wf6 MCP patch/diff failed: {:?}", &mcp_lines[0..2]));
    }
    if mcp_lines[2]["result"]["isError"] != true
        || !mcp_lines[2]["result"]["structuredContent"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("tainted")
    {
        return Err(format!(
            "wf6 MCP planner session taint check failed: {}",
            mcp_lines[2]
        ));
    }
    if mcp_lines[3]["result"]["isError"] != false {
        return Err(format!("wf6 MCP throwaway branch failed: {}", mcp_lines[3]));
    }

    // Phase 3: Operator inspects unified diff, discards throwaway branch, checks tainted commit,
    // then re-labels trusted and verifies explicit declassify preserves Trusted integrity.
    let op_diff = run_ctl(&op_sock, &["--json", "diff", "wf6-agent"])?;
    if !op_diff["patch"]
        .as_str()
        .unwrap_or("")
        .contains("-    return 'old'")
    {
        return Err(format!(
            "wf6 operator diff missing expected hunk: {op_diff}"
        ));
    }
    run_ctl(&op_sock, &["--json", "discard", "wf6-throwaway"])?;

    match call_unix(
        &op_sock,
        &ControlRequest::CommitBranch {
            volume: "ws-repo".into(),
            branch_id: "wf6-agent".into(),
            declassify: false,
        },
    )
    .map_err(|e| e.to_string())?
    {
        ControlResponse::Ok {
            result: ControlResult::CommitBranch { tainted: true, .. },
        } => {}
        other => return Err(format!("wf6 expected tainted commit, got {other:?}")),
    }

    let status_tainted = run_ctl(&op_sock, &["--json", "status"])?;
    let repo_int_after_taint = status_tainted["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "ws-repo")
        .unwrap()["integrity"]
        .as_str()
        .unwrap();
    if repo_int_after_taint != "untrusted" {
        return Err(format!(
            "wf6 expected ws-repo untrusted after tainted commit, got {repo_int_after_taint}"
        ));
    }

    // Operator restores Trusted label, runs an untrusted task, and commits with declassify=true.
    run_ctl(
        &op_sock,
        &[
            "--json",
            "label",
            "ws-repo",
            "--sensitivity",
            "sensitive",
            "--integrity",
            "trusted",
        ],
    )?;
    let declass_run = run_ctl(
        &op_sock,
        &[
            "--json",
            "run",
            "--volume",
            "ws-repo",
            "--yes",
            "--declassify",
            "--",
            "/bin/busybox",
            "sh",
            "-c",
            "echo reviewed >> /var/lib/app/README.md",
        ],
    )?;
    if declass_run["tainted"].as_bool() != Some(false)
        || declass_run["declassified"].as_bool() != Some(true)
    {
        return Err(format!(
            "wf6 expected clean declassified commit, got {declass_run}"
        ));
    }

    println!(
        "[PASS] Workflow 6 (dogfooding): host repo import -> online Public HTTPS dep hydrate -> offline alembic-mcp patch/diff + taint block -> operator diff/discard/tainted-commit/declassify."
    );
    Ok(())
}

fn spawn_tls_auth_server(
    san_host: &str,
    expected_auth_header: &'static str,
) -> (u16, Vec<u8>, Arc<std::sync::atomic::AtomicBool>) {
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

    let saw_auth = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_auth_srv = Arc::clone(&saw_auth);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls auth server");
    let port = listener.local_addr().expect("tls auth server addr").port();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let cfg = Arc::clone(&server_cfg);
            let saw = Arc::clone(&saw_auth_srv);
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
                let req = String::from_utf8_lossy(&data);
                let ok = req
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case(expected_auth_header));
                if ok {
                    saw.store(true, std::sync::atomic::Ordering::Release);
                    let body = "LLM_AUTH_OK";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let body = "MISSING_AUTH";
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.flush();
            });
        }
    });
    (port, cert_pem, saw_auth)
}

/// Scenario 7 — End-to-end interactive zero-NIC Planner Box on a real dynamically linked
/// Python OCI image pulled via Fetcher Box:
/// 1. Boundary isolation (no `/home`, no `control.sock`, no `/run/alembic/secrets`, no raw key).
/// 2. Host-side TLS auth-header injection over `AF_VSOCK` to local HTTPS LLM API mock.
/// 3. Non-bypassable `AF_VSOCK` -> `$ALEMBIC_PLANNER_SOCK` worker delegation (attached volume ok;
///    worker egress, unattached volume, and operator commit denied).
/// 4. PTY escape sanitization (OSC 52 + DCS stripped; SGR green preserved).
/// 5. Operator diff + commit.
/// 6. Abrupt disconnect + short TTL RAII teardown (session revoked, zero leaked run dirs).
pub fn run_planner_box_workflow<D: CoWDriver + Send + 'static>(
    root: &Path,
    driver: D,
    assets: &RuntimeAssets,
    fetcher_rootfs: &Path,
) -> Result<(), String> {
    use alembic::daemon::DaemonImageManager;
    use alembic_control_api::call_unix_agent;
    use alembic_egress_proxy::AuthHeaderSpec;
    use alembic_oci_fetcher::test_registry::{
        OCI_LAYER_GZIP_MEDIA_TYPE, OCI_LAYER_TAR_MEDIA_TYPE, TestRegistry,
    };
    use alembic_oci_fetcher::{
        OciCacheStore, OciContainerConfig, OciImageConfig, TarEntry, TarEntryKind,
        write_ustar_archive,
    };
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::Ordering;

    if root.exists() {
        let _ = fs::remove_dir_all(root);
    }
    fs::create_dir_all(root).map_err(|e| format!("create wf7 root: {e}"))?;

    let py_layer_path = std::env::var_os("ALEMBIC_OCI_PYTHON_LAYER")
        .ok_or_else(|| "missing ALEMBIC_OCI_PYTHON_LAYER env var".to_string())?;
    let py_layer_gz =
        fs::read(&py_layer_path).map_err(|e| format!("read ALEMBIC_OCI_PYTHON_LAYER: {e}"))?;

    let agent_script = r#"import json, os, socket, sys, http.client

llm_port = int(sys.argv[1])

# 1. Verify boundary isolation.
assert not os.path.exists("/home") or len(os.listdir("/home")) == 0, "home leaked"
assert not os.path.exists("/run/alembic/control.sock"), "control.sock leaked"
assert not os.path.exists("/run/alembic/secrets") or len(os.listdir("/run/alembic/secrets")) == 0, "secrets dir leaked"
assert "wf7-llm-token" not in json.dumps(dict(os.environ)), "raw api key leaked into env"

# 2. Host-side TLS auth-header injection over AF_VSOCK HTTP proxy.
conn = http.client.HTTPConnection("127.0.0.1", 3128, timeout=10)
conn.request("GET", f"http://llm.allowed.test:{llm_port}/v1/check", headers={"Host": f"llm.allowed.test:{llm_port}", "Authorization": "Bearer SPOOF"})
resp = conn.getresponse()
body = resp.read().decode()
assert resp.status == 200 and body == "LLM_AUTH_OK", f"llm proxy failed: {resp.status} {body}"

# 3. Non-bypassable AF_VSOCK -> $ALEMBIC_PLANNER_SOCK worker delegation.
psock = os.environ["ALEMBIC_PLANNER_SOCK"]
def rpc(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    s.connect(psock)
    s.sendall((json.dumps(obj) + "\n").encode())
    f = s.makefile("r")
    last = None
    for line in f:
        msg = json.loads(line)
        if msg.get("status") != "chunk":
            last = msg
            break
    s.close()
    return last

# Attached volume offline worker succeeds.
ok = rpc({
    "op": "run_workspace",
    "volume": "repo",
    "branch_id": "wf7-worker",
    "intent": "commit",
    "workspace": {
        "id": "w-ok",
        "integrity": "untrusted",
        "egress": {"kind": "none"},
        "mounts": [{"volume_id": "repo", "intent": "branch_commit", "branch_id": "wf7-worker"}],
        "secrets": []
    },
    "command": ["/bin/busybox", "sh", "-c", "echo hello-from-planner-worker > /var/lib/app/agent_note.txt"]
})
assert ok["status"] == "ok" and ok["result"]["exit_code"] == 0, f"worker failed: {ok}"

diff = rpc({"op": "diff_branch_patch", "branch_id": "wf7-worker"})
assert diff["status"] == "ok" and "+hello-from-planner-worker" in diff["result"]["patch"], f"diff failed: {diff}"

# Worker egress denied.
deny_eg = rpc({
    "op": "run_workspace",
    "volume": "repo",
    "branch_id": "wf7-eg",
    "intent": "discard",
    "workspace": {
        "id": "w-eg",
        "integrity": "untrusted",
        "egress": {"kind": "restricted", "policy_id": "llm-api"},
        "mounts": [{"volume_id": "repo", "intent": "fork_discard", "branch_id": "wf7-eg"}],
        "secrets": []
    },
    "command": ["/bin/busybox", "true"]
})
assert deny_eg["status"] == "error" and deny_eg["code"] == "policy_denied", f"worker egress not denied: {deny_eg}"

# Unattached volume denied.
deny_vol = rpc({
    "op": "run_workspace",
    "volume": "vault",
    "branch_id": "wf7-v",
    "intent": "discard",
    "workspace": {
        "id": "w-v",
        "integrity": "untrusted",
        "egress": {"kind": "none"},
        "mounts": [{"volume_id": "vault", "intent": "fork_discard", "branch_id": "wf7-v"}],
        "secrets": []
    },
    "command": ["/bin/busybox", "true"]
})
assert deny_vol["status"] == "error" and deny_vol["code"] == "policy_denied", f"unattached vol not denied: {deny_vol}"

# Operator commit denied.
deny_commit = rpc({"op": "commit_branch", "volume": "repo", "branch_id": "wf7-worker", "declassify": False})
assert deny_commit["status"] == "error" and deny_commit["code"] == "unauthorized", f"commit not denied: {deny_commit}"

# 4. Emit OSC 52 + DCS attacks alongside valid SGR green output.
sys.stdout.write("\x1b]52;c;ZXZpbA==\x07\x1bP1$r\x1b\\\x1b[32mAGENT_OK\x1b[0m\n")
sys.stdout.flush()
"#;
    let script_layer = write_ustar_archive(&[
        TarEntry {
            path: "opt".into(),
            mode: 0o755,
            kind: TarEntryKind::Dir,
        },
        TarEntry {
            path: "opt/agent_test.py".into(),
            mode: 0o644,
            kind: TarEntryKind::File(agent_script.as_bytes().to_vec()),
        },
    ])
    .map_err(|e| format!("wf7 build script OCI layer: {e}"))?;

    let reg = TestRegistry::start().map_err(|e| format!("wf7 start TestRegistry: {e}"))?;
    let img_cfg = OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["python3".into()]),
            cmd: Some(vec!["--version".into()]),
            env: Some(vec!["PATH=/usr/local/bin:/usr/bin:/bin".into()]),
            working_dir: Some("/tmp".into()),
        }),
    };
    reg.publish_image(
        "upstream/python-agent",
        "v1",
        &img_cfg,
        &[
            (OCI_LAYER_GZIP_MEDIA_TYPE, py_layer_gz),
            (OCI_LAYER_TAR_MEDIA_TYPE, script_layer),
        ],
    )
    .map_err(|e| format!("wf7 publish python agent image: {e}"))?;

    let (llm_port, ca_pem, saw_auth) =
        spawn_tls_auth_server("llm.allowed.test", "Authorization: Bearer wf7-llm-token");

    let state_root = root.join("state");
    let runtime_root = root.join("runtime");
    fs::create_dir_all(&runtime_root).map_err(|e| format!("mkdir wf7 runtime: {e}"))?;
    let mut state = StateManager::open(&state_root, driver).map_err(|e| e.to_string())?;

    let shm_root = Path::new("/dev/shm");
    if !is_ram_backed_mount(shm_root) {
        return Err("wf7 /dev/shm is not a verified tmpfs/ramfs mount".into());
    }
    let mut vault = SecretVault::open(root.join("vault.json"), SecretVault::generate_key())
        .map_err(|e| format!("wf7 open secret vault: {e}"))?;
    vault
        .seal("llm-api-key", "egress-llm-api", b"wf7-llm-token")
        .map_err(|e| format!("wf7 seal llm-api-key: {e}"))?;
    state
        .update_policy(|p| {
            p.upsert_secret(SecretSpec {
                id: "llm-api-key".into(),
            })
        })
        .map_err(|e| format!("wf7 register llm-api-key: {e}"))?;

    let mut dyn_assets = assets.clone();
    dyn_assets.oci_fetcher_rootfs = fetcher_rootfs.to_path_buf();
    let cache = OciCacheStore::new(state_root.join("oci/cache.json"));

    let mut executor = VmmWorkspaceExecutor::new(dyn_assets.clone(), runtime_root.clone());
    executor.oci_cache = Some(cache.clone());
    executor.extra_ca_pem = Some(ca_pem);
    executor.secret_vault = Some((
        Arc::new(std::sync::Mutex::new(vault)),
        shm_root.to_path_buf(),
    ));
    executor.egress_policies.insert(
        "llm-api".into(),
        EgressPolicy {
            policy_id: "llm-api".into(),
            allowed_targets: vec![AllowedTarget {
                host: "llm.allowed.test".into(),
                port: llm_port,
                allow_connect: false,
                force_tls: true,
                auth_header: Some(AuthHeaderSpec {
                    secret_id: "llm-api-key".into(),
                    header_name: "Authorization".into(),
                    value_prefix: "Bearer ".into(),
                }),
            }],
        },
    );
    executor.dns_resolver = Some(Arc::new(|_h: &str, _p: u16| {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }));
    executor.allow_private_ips_for_test = true;

    let mut img_mgr = DaemonImageManager::new(
        state_root.clone(),
        runtime_root.clone(),
        alembic::daemon::DriverKind::Dir,
        dyn_assets,
        cache,
    );
    img_mgr.dns_resolver = Some(Arc::new(|_h: &str, _p: u16| {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }));
    img_mgr.allow_private_ips_for_test = true;

    let exec_arc = Arc::new(executor);
    let ws_exec: Arc<dyn alembic_control_api::WorkspaceExecutor> = exec_arc.clone();
    let ag_exec: Arc<dyn alembic_control_api::AgentSessionExecutor> = exec_arc;
    let server = Arc::new(
        ControlServer::new(state)
            .with_executor(ws_exec)
            .with_agent_executor(ag_exec)
            .with_image_manager(Arc::new(img_mgr)),
    );
    server.reconcile_policy()?;
    let op_sock = root.join("control.sock");
    let op_listener = bind_role_socket_with_group(&op_sock, None).map_err(|e| e.to_string())?;
    let op_srv = Arc::clone(&server);
    let srv_check = Arc::clone(&server);
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(op_listener, op_srv, ClientRole::Operator);
    });

    // Pull the real dynamically linked Python OCI image through Fetcher Box.
    let img_ref = reg.image_ref("registry.oci.example", "upstream/python-agent", "v1");
    run_ctl(
        &op_sock,
        &["--json", "image", "pull", &img_ref, "--name", "py-agent"],
    )?;

    for (name, sens, integ) in [
        ("repo", "sensitive", "trusted"),
        ("vault", "sensitive", "trusted"),
    ] {
        run_ctl(
            &op_sock,
            &[
                "--json",
                "volumes",
                "init",
                name,
                "--mode",
                "branchable",
                "--sensitivity",
                sens,
                "--integrity",
                integ,
            ],
        )?;
    }
    match call_unix(
        &op_sock,
        &ControlRequest::AllowRestrictedPolicy {
            policy_id: "llm-api".into(),
        },
    )
    .map_err(|e| e.to_string())?
    {
        ControlResponse::Ok { .. } => {}
        other => return Err(format!("wf7 allow llm-api failed: {other:?}")),
    }

    let mut pty_out = Vec::new();
    let resp = call_unix_agent(
        &op_sock,
        &ControlRequest::StartAgentSession {
            volumes: vec!["repo".into()],
            rootfs: "py-agent".into(),
            egress: EgressClass::Restricted {
                policy_id: "llm-api".into(),
            },
            command: vec![
                "python3".into(),
                "/opt/agent_test.py".into(),
                llm_port.to_string(),
            ],
            ttl_secs: Some(90),
        },
        std::io::empty(),
        |chunk| {
            pty_out.extend_from_slice(chunk);
            Ok(())
        },
    )
    .map_err(|e| format!("wf7 agent session io error: {e}"))?;

    let sid = match resp {
        ControlResponse::Ok {
            result:
                ControlResult::AgentSession {
                    session_id,
                    exit_code: 0,
                    timed_out: false,
                },
        } => session_id,
        other => {
            return Err(format!(
                "wf7 agent session failed: {other:?}\npty_out={}",
                String::from_utf8_lossy(&pty_out)
            ));
        }
    };
    if !saw_auth.load(Ordering::Acquire) {
        return Err("wf7 mock HTTPS server never received injected Authorization header".into());
    }
    if srv_check.has_agent_session(&sid) {
        return Err("wf7 SessionGrant survived clean exit".into());
    }

    let pty_text = String::from_utf8_lossy(&pty_out);
    if !pty_text.contains("\x1b[32mAGENT_OK\x1b[0m") {
        return Err(format!("wf7 PTY output missing SGR AGENT_OK: {pty_text:?}"));
    }
    for bad in ["ZXZpbA==", "\x1b]52", "\x1bP1$r"] {
        if pty_text.contains(bad) {
            return Err(format!(
                "wf7 PTY sanitizer leaked forbidden sequence {bad:?}: {pty_text:?}"
            ));
        }
    }

    // 5. Operator inspects diff and commits worker branch.
    let op_diff = run_ctl(&op_sock, &["--json", "diff", "wf7-worker"])?;
    if !op_diff["patch"]
        .as_str()
        .unwrap_or("")
        .contains("+hello-from-planner-worker")
    {
        return Err(format!("wf7 operator diff missing note: {op_diff}"));
    }
    match call_unix(
        &op_sock,
        &ControlRequest::CommitBranch {
            volume: "repo".into(),
            branch_id: "wf7-worker".into(),
            declassify: false,
        },
    )
    .map_err(|e| e.to_string())?
    {
        ControlResponse::Ok {
            result: ControlResult::CommitBranch { tainted: true, .. },
        } => {}
        other => return Err(format!("wf7 operator commit failed: {other:?}")),
    }

    // 6a. Abrupt client disconnect triggers RAII teardown & session revocation.
    {
        let mut s = UnixStream::connect(&op_sock).map_err(|e| e.to_string())?;
        let req = serde_json::to_vec(&ControlRequest::StartAgentSession {
            volumes: vec!["repo".into()],
            rootfs: "py-agent".into(),
            egress: EgressClass::None,
            command: vec![
                "python3".into(),
                "-c".into(),
                "import time; time.sleep(60)".into(),
            ],
            ttl_secs: Some(60),
        })
        .map_err(|e| e.to_string())?;
        s.write_all(&req).map_err(|e| e.to_string())?;
        s.write_all(b"\n").map_err(|e| e.to_string())?;
        s.flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        BufReader::new(s.try_clone().map_err(|e| e.to_string())?)
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        let started: ControlResponse =
            serde_json::from_str(&line).map_err(|e| format!("parse AgentStarted: {e}: {line}"))?;
        let disc_sid = match started {
            ControlResponse::AgentStarted { session_id } => session_id,
            other => {
                return Err(format!(
                    "wf7 disconnect expected AgentStarted, got {other:?}"
                ));
            }
        };
        drop(s);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while srv_check.has_agent_session(&disc_sid) && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        if srv_check.has_agent_session(&disc_sid) {
            return Err("wf7 disconnect did not revoke SessionGrant".into());
        }
    }

    // 6b. Short TTL triggers RAII teardown.
    let ttl_resp = call_unix_agent(
        &op_sock,
        &ControlRequest::StartAgentSession {
            volumes: vec!["repo".into()],
            rootfs: "py-agent".into(),
            egress: EgressClass::None,
            command: vec![
                "python3".into(),
                "-c".into(),
                "import time; time.sleep(60)".into(),
            ],
            ttl_secs: Some(2),
        },
        std::io::empty(),
        |_| Ok(()),
    )
    .map_err(|e| format!("wf7 ttl test io error: {e}"))?;
    match ttl_resp {
        ControlResponse::Ok {
            result:
                ControlResult::AgentSession {
                    session_id,
                    timed_out: true,
                    ..
                },
        } => {
            if srv_check.has_agent_session(&session_id) {
                return Err("wf7 TTL expiry did not revoke SessionGrant".into());
            }
        }
        other => {
            return Err(format!(
                "wf7 TTL test expected timed_out=true, got {other:?}"
            ));
        }
    }

    let leftovers: Vec<_> = fs::read_dir(&runtime_root)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    if !leftovers.is_empty() {
        return Err(format!(
            "wf7 leaked runtime dirs after teardown: {leftovers:?}"
        ));
    }

    println!(
        "[PASS] Workflow 7 (Planner Box): dynamic Python OCI, boundary isolation, host TLS auth-header injection, AF_VSOCK planner delegation, PTY OSC 52/DCS sanitization, operator diff/commit, disconnect & TTL RAII teardown."
    );
    Ok(())
}

fn spawn_tls_sse_llm_server(
    hostname: &str,
    expected_auth_header: &str,
) -> (u16, Vec<u8>, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::Ordering;

    let cert = rcgen::generate_simple_self_signed(vec![hostname.to_owned()]).unwrap();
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
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let saw_valid = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_bg = Arc::clone(&saw_valid);
    let expected = expected_auth_header.to_ascii_lowercase();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let cfg = Arc::clone(&server_cfg);
            let saw = Arc::clone(&saw_bg);
            let expected = expected.clone();
            thread::spawn(move || {
                let Ok(sc) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(sc, conn);
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(5).any(|w| w == b"0\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&raw);
                let lower = text.to_ascii_lowercase();
                let has_expected = lower.lines().any(|l| l.trim() == expected);
                let has_spoof = lower.contains("spoof");
                let has_prompt = text.contains("open-harness-prompt");
                let has_chunked = lower.contains("transfer-encoding: chunked");
                if has_expected && !has_spoof && has_prompt && has_chunked {
                    saw.store(true, Ordering::Release);
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.flush();
                    for tok in ["data: tok-1\n\n", "data: tok-2\n\n", "data: tok-3\n\n"] {
                        let _ = write!(stream, "{:x}\r\n{tok}\r\n", tok.len());
                        let _ = stream.flush();
                        thread::sleep(Duration::from_millis(30));
                    }
                    let _ = stream.write_all(b"0\r\n\r\n");
                } else {
                    let body = "BAD_SSE_REQ";
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.flush();
            });
        }
    });
    (port, cert_pem, saw_valid)
}

/// Runs Workflow 8 (vendor-neutral open harness): dynamic Python OCI + `TIOCSWINSZ` resize
/// propagation + full-screen TUI SGR/alt-screen with OSC 52 sanitization + chunked POST over
/// host-injected TLS `egress-proxy` returning incremental SSE + offline worker delegation over
/// `AF_VSOCK` + symmetric intra-volume relative symlink `import`/`export` + `image rm` GC.
pub fn run_open_harness_workflow<D: CoWDriver + Send + 'static>(
    root: &Path,
    driver: D,
    assets: &RuntimeAssets,
    fetcher_rootfs: &Path,
) -> Result<(), String> {
    use alembic::daemon::DaemonImageManager;
    use alembic_control_api::call_unix_agent_with_resize;
    use alembic_egress_proxy::AuthHeaderSpec;
    use alembic_oci_fetcher::test_registry::{
        OCI_LAYER_GZIP_MEDIA_TYPE, OCI_LAYER_TAR_MEDIA_TYPE, TestRegistry,
    };
    use alembic_oci_fetcher::{
        OciCacheStore, OciContainerConfig, OciImageConfig, TarEntry, TarEntryKind,
        write_ustar_archive,
    };
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;

    if root.exists() {
        let _ = fs::remove_dir_all(root);
    }
    fs::create_dir_all(root).map_err(|e| format!("create wf8 root: {e}"))?;

    let py_layer_path = std::env::var_os("ALEMBIC_OCI_PYTHON_LAYER")
        .ok_or_else(|| "missing ALEMBIC_OCI_PYTHON_LAYER env var".to_string())?;
    let py_layer_gz =
        fs::read(&py_layer_path).map_err(|e| format!("read ALEMBIC_OCI_PYTHON_LAYER: {e}"))?;

    let harness_script = r#"import http.client, json, os, socket, sys, time

llm_port = int(sys.argv[1])

# 1. Wait for TIOCSWINSZ (rows=42, cols=132) delivered over framed PTY vsock channel.
deadline = time.monotonic() + 3.0
got = None
while time.monotonic() < deadline:
    try:
        sz = os.get_terminal_size()
        if (sz.columns, sz.lines) == (132, 42):
            got = (sz.columns, sz.lines)
            break
    except OSError:
        pass
    time.sleep(0.05)
assert got == (132, 42), f"expected terminal size (132, 42), got {got}"

# 2. Emit full-screen TUI alt-screen + SGR green alongside adversarial OSC 52.
sys.stdout.write("\x1b[?1049h\x1b]52;c;ZXZpbA==\x07\x1b[32mTUI_OK\x1b[0m\x1b[?1049l\n")
sys.stdout.flush()

# 3. Send bounded chunked HTTP/1.1 POST via HTTP_PROXY and read incremental SSE stream.
prompt_bytes = b'{"prompt":"open-harness-prompt"}'
raw_req = (
    f"POST http://llm.allowed.test:{llm_port}/v1/chat/completions HTTP/1.1\r\n"
    f"Host: llm.allowed.test:{llm_port}\r\n"
    "Authorization: Bearer SPOOF\r\n"
    "Content-Type: application/json\r\n"
    "Transfer-Encoding: chunked\r\n\r\n"
    f"{len(prompt_bytes):x}\r\n"
).encode() + prompt_bytes + b"\r\n0\r\n\r\n"
sock = socket.create_connection(("127.0.0.1", 3128), timeout=10)
sock.sendall(raw_req)
chunks = []
while True:
    data = sock.recv(4096)
    if not data:
        break
    chunks.append(data)
sock.close()
raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
assert raw_resp.startswith("HTTP/1.1 200"), f"SSE status error: {raw_resp[:200]}"
for expected_tok in ("data: tok-1", "data: tok-2", "data: tok-3"):
    assert expected_tok in raw_resp, f"missing SSE token {expected_tok} in {raw_resp!r}"
sys.stdout.write("SSE_OK=tok-1,tok-2,tok-3\n")
sys.stdout.flush()

# 4. Offline worker delegation over AF_VSOCK -> planner.sock patching repo.
psock = os.environ["ALEMBIC_PLANNER_SOCK"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(30)
s.connect(psock)
s.sendall((json.dumps({
    "op": "run_workspace",
    "volume": "repo",
    "branch_id": "wf8-patch",
    "intent": "commit",
    "workspace": {
        "id": "w-wf8",
        "integrity": "untrusted",
        "egress": {"kind": "none"},
        "mounts": [{"volume_id": "repo", "intent": "branch_commit", "branch_id": "wf8-patch"}],
        "secrets": []
    },
    "command": ["/bin/busybox", "sh", "-c", "echo harness-patch-ok > /var/lib/app/patch.txt"]
}) + "\n").encode())
f = s.makefile("r")
last = None
for line in f:
    msg = json.loads(line)
    if msg.get("status") != "chunk":
        last = msg
        break
s.close()
assert last and last["status"] == "ok" and last["result"]["exit_code"] == 0, f"worker failed: {last}"
sys.stdout.write("WINSZ_OK=42x132\n")
sys.stdout.flush()
"#;
    let script_layer = write_ustar_archive(&[
        TarEntry {
            path: "opt".into(),
            mode: 0o755,
            kind: TarEntryKind::Dir,
        },
        TarEntry {
            path: "opt/open_harness.py".into(),
            mode: 0o644,
            kind: TarEntryKind::File(harness_script.as_bytes().to_vec()),
        },
    ])
    .map_err(|e| format!("wf8 build script OCI layer: {e}"))?;

    let reg = TestRegistry::start().map_err(|e| format!("wf8 start TestRegistry: {e}"))?;
    let img_cfg = OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["python3".into()]),
            cmd: Some(vec!["--version".into()]),
            env: Some(vec!["PATH=/usr/local/bin:/usr/bin:/bin".into()]),
            working_dir: Some("/tmp".into()),
        }),
    };
    reg.publish_image(
        "upstream/open-harness",
        "v1",
        &img_cfg,
        &[
            (OCI_LAYER_GZIP_MEDIA_TYPE, py_layer_gz),
            (OCI_LAYER_TAR_MEDIA_TYPE, script_layer),
        ],
    )
    .map_err(|e| format!("wf8 publish open-harness image: {e}"))?;

    let (llm_port, ca_pem, saw_sse_auth) =
        spawn_tls_sse_llm_server("llm.allowed.test", "Authorization: Bearer wf8-sse-token");

    let state_root = root.join("state");
    let runtime_root = root.join("runtime");
    fs::create_dir_all(&runtime_root).map_err(|e| format!("mkdir wf8 runtime: {e}"))?;
    let mut state = StateManager::open(&state_root, driver).map_err(|e| e.to_string())?;

    let shm_root = Path::new("/dev/shm");
    if !is_ram_backed_mount(shm_root) {
        return Err("wf8 /dev/shm is not a verified tmpfs/ramfs mount".into());
    }
    let mut vault = SecretVault::open(root.join("vault.json"), SecretVault::generate_key())
        .map_err(|e| format!("wf8 open secret vault: {e}"))?;
    vault
        .seal("llm-sse-key", "egress-llm-sse", b"wf8-sse-token")
        .map_err(|e| format!("wf8 seal llm-sse-key: {e}"))?;
    state
        .update_policy(|p| {
            p.upsert_secret(SecretSpec {
                id: "llm-sse-key".into(),
            })
        })
        .map_err(|e| format!("wf8 register llm-sse-key: {e}"))?;

    let mut dyn_assets = assets.clone();
    dyn_assets.oci_fetcher_rootfs = fetcher_rootfs.to_path_buf();
    let cache = OciCacheStore::new(state_root.join("oci/cache.json"));

    let mut executor = VmmWorkspaceExecutor::new(dyn_assets.clone(), runtime_root.clone());
    executor.oci_cache = Some(cache.clone());
    executor.extra_ca_pem = Some(ca_pem);
    executor.secret_vault = Some((
        Arc::new(std::sync::Mutex::new(vault)),
        shm_root.to_path_buf(),
    ));
    executor.egress_policies.insert(
        "llm-sse".into(),
        EgressPolicy {
            policy_id: "llm-sse".into(),
            allowed_targets: vec![AllowedTarget {
                host: "llm.allowed.test".into(),
                port: llm_port,
                allow_connect: false,
                force_tls: true,
                auth_header: Some(AuthHeaderSpec {
                    secret_id: "llm-sse-key".into(),
                    header_name: "Authorization".into(),
                    value_prefix: "Bearer ".into(),
                }),
            }],
        },
    );
    executor.dns_resolver = Some(Arc::new(|_h: &str, _p: u16| {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }));
    executor.allow_private_ips_for_test = true;

    let mut img_mgr = DaemonImageManager::new(
        state_root.clone(),
        runtime_root.clone(),
        alembic::daemon::DriverKind::Dir,
        dyn_assets,
        cache,
    );
    img_mgr.dns_resolver = Some(Arc::new(|_h: &str, _p: u16| {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }));
    img_mgr.allow_private_ips_for_test = true;

    let exec_arc = Arc::new(executor);
    let ws_exec: Arc<dyn alembic_control_api::WorkspaceExecutor> = exec_arc.clone();
    let ag_exec: Arc<dyn alembic_control_api::AgentSessionExecutor> = exec_arc;
    let server = Arc::new(
        ControlServer::new(state)
            .with_executor(ws_exec)
            .with_agent_executor(ag_exec)
            .with_image_manager(Arc::new(img_mgr)),
    );
    server.reconcile_policy()?;
    let op_sock = root.join("control.sock");
    let op_listener = bind_role_socket_with_group(&op_sock, None).map_err(|e| e.to_string())?;
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(op_listener, server, ClientRole::Operator);
    });

    // 1. Import repo containing a safe intra-volume relative symlink.
    let src_dir = root.join("src-repo");
    fs::create_dir_all(src_dir.join("docs")).map_err(|e| e.to_string())?;
    fs::write(src_dir.join("README.md"), b"open-harness repo\n").map_err(|e| e.to_string())?;
    std::os::unix::fs::symlink("../README.md", src_dir.join("docs/README.md"))
        .map_err(|e| e.to_string())?;

    run_ctl(
        &op_sock,
        &[
            "--json",
            "volumes",
            "init",
            "repo",
            "--mode",
            "branchable",
            "--sensitivity",
            "sensitive",
            "--integrity",
            "trusted",
        ],
    )?;
    run_ctl(
        &op_sock,
        &[
            "--json",
            "volumes",
            "import",
            "repo",
            src_dir.to_str().unwrap(),
        ],
    )?;
    match call_unix(
        &op_sock,
        &ControlRequest::AllowRestrictedPolicy {
            policy_id: "llm-sse".into(),
        },
    )
    .map_err(|e| e.to_string())?
    {
        ControlResponse::Ok { .. } => {}
        other => return Err(format!("wf8 allow llm-sse failed: {other:?}")),
    }

    // 2. Pull the dynamically linked Python open-harness OCI image and verify image ls.
    let img_ref = reg.image_ref("registry.oci.example", "upstream/open-harness", "v1");
    run_ctl(
        &op_sock,
        &["--json", "image", "pull", &img_ref, "--name", "py-harness"],
    )?;
    let ls_out = run_ctl(&op_sock, &["--json", "image", "ls"])?;
    if !ls_out.to_string().contains("py-harness") {
        return Err(format!("wf8 image ls missing py-harness: {ls_out}"));
    }

    // 3. Launch interactive Planner Box session with (rows=42, cols=132) resize event.
    let (resize_tx, resize_rx) = mpsc::channel();
    resize_tx.send((42, 132)).map_err(|e| e.to_string())?;
    let mut pty_out = Vec::new();
    let resp = call_unix_agent_with_resize(
        &op_sock,
        &ControlRequest::StartAgentSession {
            volumes: vec!["repo".into()],
            rootfs: "py-harness".into(),
            egress: EgressClass::Restricted {
                policy_id: "llm-sse".into(),
            },
            command: vec![
                "python3".into(),
                "/opt/open_harness.py".into(),
                llm_port.to_string(),
            ],
            ttl_secs: Some(90),
        },
        std::io::empty(),
        Some(resize_rx),
        |chunk| {
            pty_out.extend_from_slice(chunk);
            Ok(())
        },
    )
    .map_err(|e| format!("wf8 agent session io error: {e}"))?;

    match resp {
        ControlResponse::Ok {
            result: ControlResult::AgentSession { exit_code: 0, .. },
        } => {}
        other => {
            return Err(format!(
                "wf8 open-harness session failed: {other:?}\nPTY:\n{}",
                String::from_utf8_lossy(&pty_out)
            ));
        }
    }
    let pty_text = String::from_utf8_lossy(&pty_out);
    if !saw_sse_auth.load(Ordering::Acquire) {
        return Err("wf8 TLS SSE server did not observe injected auth + chunked prompt".into());
    }
    if !pty_text.contains("WINSZ_OK=42x132")
        || !pty_text.contains("TUI_OK")
        || !pty_text.contains("\x1b[32m")
        || !pty_text.contains("SSE_OK=tok-1,tok-2,tok-3")
    {
        return Err(format!("wf8 missing expected PTY markers: {pty_text:?}"));
    }
    if pty_text.contains("ZXZpbA==") || pty_text.contains("\x1b]52") {
        return Err(format!("wf8 OSC 52 was not sanitized: {pty_text:?}"));
    }

    // 4. Operator diff, commit, and export (verifying patch.txt AND docs/README.md symlink).
    let diff_out = run_ctl(&op_sock, &["--json", "diff", "wf8-patch"])?;
    if !diff_out["patch"]
        .as_str()
        .is_some_and(|p| p.contains("+harness-patch-ok"))
    {
        return Err(format!("wf8 diff missing patch line: {diff_out}"));
    }
    run_ctl(
        &op_sock,
        &["--json", "commit", "repo", "wf8-patch", "--declassify"],
    )?;
    let exp_dir = root.join("exported");
    run_ctl(
        &op_sock,
        &[
            "--json",
            "volumes",
            "export",
            "repo",
            exp_dir.to_str().unwrap(),
        ],
    )?;
    let patch_bytes = fs::read_to_string(exp_dir.join("patch.txt"))
        .map_err(|e| format!("wf8 read exported patch.txt: {e}"))?;
    if patch_bytes.trim() != "harness-patch-ok" {
        return Err(format!(
            "wf8 unexpected exported patch.txt: {patch_bytes:?}"
        ));
    }
    let sym_target = fs::read_link(exp_dir.join("docs/README.md"))
        .map_err(|e| format!("wf8 read exported symlink: {e}"))?;
    if sym_target != Path::new("../README.md") {
        return Err(format!(
            "wf8 unexpected exported symlink target: {}",
            sym_target.display()
        ));
    }

    // 5. Remove OCI image and confirm unreferenced snapshots were pruned.
    let rm_val = run_ctl(&op_sock, &["--json", "image", "rm", "py-harness"])?;
    if rm_val["removed"] != true
        || rm_val["pruned_snapshots"]
            .as_array()
            .is_none_or(Vec::is_empty)
    {
        return Err(format!("wf8 image rm did not prune snapshots: {rm_val}"));
    }
    let ls_after = run_ctl(&op_sock, &["--json", "image", "ls"])?;
    if ls_after.to_string().contains("py-harness") {
        return Err(format!("wf8 image ls still lists py-harness: {ls_after}"));
    }

    println!(
        "[PASS] Workflow 8 (open harness): dynamic Python OCI, TIOCSWINSZ resize (42x132), TUI SGR/alt-screen + OSC 52 strip, chunked POST + injected TLS SSE streaming, AF_VSOCK worker patch, symlink import/export round-trip, and image rm layer GC."
    );
    Ok(())
}
