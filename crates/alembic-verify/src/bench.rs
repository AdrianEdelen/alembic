//! Reproducible microVM cold-start and large-repo `import`/`diff`/`export` benchmarks.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use alembic::RuntimeAssets;
use alembic::daemon::{VmmWorkspaceExecutor, bind_role_socket_with_group};
use alembic_control_api::{
    ClientRole, ControlRequest, ControlResponse, ControlResult, ControlServer, call_unix,
    serve_unix_listener_for_role,
};
use alembic_gatekeeper::{EgressClass, Integrity, MountIntent, MountSpec, WorkspaceReq};
use state_btrfs::{BranchIntent, CoWDriver, StateManager};

fn run_ctl(sock: &Path, args: &[&str]) -> Result<String, String> {
    let mut full: Vec<String> = vec!["--socket".into(), sock.display().to_string()];
    full.extend(args.iter().map(|s| (*s).to_string()));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut stdin = io::empty();
    alembicctl::execute(&full, &mut stdin, &mut stdout, &mut stderr).map_err(|e| {
        format!(
            "alembicctl {args:?} failed: {e}\n{}",
            String::from_utf8_lossy(&stderr)
        )
    })?;
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

fn read_vm_hwm_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn generate_realistic_repo(root: &Path, files: usize) -> Result<(), String> {
    const DIRS: usize = 50;
    fs::create_dir_all(root).map_err(|e| format!("mkdir bench repo: {e}"))?;
    fs::write(
        root.join(".gitignore"),
        "target/\n*.log\n!keep.log\n**/cache/\n",
    )
    .map_err(|e| e.to_string())?;
    for d in 0..DIRS {
        let dir = root.join(format!("pkg-{d:02}/src"));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        if d % 5 == 0 {
            fs::write(dir.join(".gitignore"), "*.tmp\n!keep.tmp\nbuild/\n")
                .map_err(|e| e.to_string())?;
        }
        // Ignored noise files so `IgnoreMatcher` runs on realistic ignored subtrees.
        fs::write(dir.join("noise.log"), b"ignored-log\n").map_err(|e| e.to_string())?;
        fs::write(dir.join("keep.log"), b"kept-log\n").map_err(|e| e.to_string())?;
        let cache_dir = dir.join("cache");
        fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
        fs::write(cache_dir.join("stale.bin"), b"ignored-cache").map_err(|e| e.to_string())?;
    }
    // Create exact count of tracked source files across the 50 package directories.
    let kept_logs = DIRS;
    let remaining = files.saturating_sub(kept_logs + 1);
    for i in 0..remaining {
        let d = i % DIRS;
        let path = root.join(format!("pkg-{d:02}/src/mod_{i:05}.rs"));
        let content = format!(
            "pub fn value_{i}() -> usize {{ {} }}\n",
            i.wrapping_mul(2654435761) % 997
        );
        fs::write(path, content).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn summarize_ms(label: &str, samples: &[f64]) {
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let min = sorted.first().copied().unwrap_or(0.0);
    let max = sorted.last().copied().unwrap_or(0.0);
    let p50 = sorted[sorted.len() / 2];
    let mean = sorted.iter().sum::<f64>() / (sorted.len().max(1) as f64);
    println!(
        "[BENCH] {label}: runs={} min={min:.1}ms p50={p50:.1}ms mean={mean:.1}ms max={max:.1}ms",
        sorted.len()
    );
}

pub fn run_bench<D: CoWDriver + Send + 'static>(
    root: &Path,
    driver: D,
    assets: &RuntimeAssets,
    runs: usize,
    files: usize,
) -> Result<(), String> {
    if root.exists() {
        let _ = fs::remove_dir_all(root);
    }
    fs::create_dir_all(root).map_err(|e| format!("create bench root: {e}"))?;

    let state_root = root.join("state");
    let runtime_root = root.join("runtime");
    fs::create_dir_all(&runtime_root).map_err(|e| e.to_string())?;

    let state = StateManager::open(&state_root, driver).map_err(|e| e.to_string())?;
    let executor = VmmWorkspaceExecutor::new(assets.clone(), runtime_root);
    let server = Arc::new(ControlServer::new(state).with_executor(Arc::new(executor)));
    server.reconcile_policy()?;

    let sock = root.join("control.sock");
    let listener = bind_role_socket_with_group(&sock, None).map_err(|e| e.to_string())?;
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    // 1. Cold-start microVM latency benchmark.
    run_ctl(
        &sock,
        &[
            "--json",
            "volumes",
            "init",
            "bench-vm",
            "--mode",
            "branchable",
            "--sensitivity",
            "public",
            "--integrity",
            "untrusted",
        ],
    )?;
    let mut boot_ms = Vec::with_capacity(runs.max(1));
    for i in 0..runs.max(1) {
        let branch = format!("b-bench-{i}");
        let start = Instant::now();
        run_ctl(
            &sock,
            &[
                "--json",
                "run",
                "--volume",
                "bench-vm",
                "--branch",
                &branch,
                "--egress",
                "none",
                "--no",
                "--",
                "/bin/busybox",
                "true",
            ],
        )?;
        boot_ms.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    summarize_ms("microvm_cold_start (run -- true)", &boot_ms);

    // 2. Large-repo import / diff / export benchmark.
    if files > 0 {
        let repo_dir = root.join("src-repo");
        let gen_t0 = Instant::now();
        generate_realistic_repo(&repo_dir, files)?;
        println!(
            "[BENCH] repo_gen: target_files={files} wall={:.1}ms",
            gen_t0.elapsed().as_secs_f64() * 1000.0
        );

        run_ctl(
            &sock,
            &[
                "--json",
                "volumes",
                "init",
                "bench-repo",
                "--mode",
                "branchable",
                "--sensitivity",
                "public",
                "--integrity",
                "trusted",
            ],
        )?;

        let imp_t0 = Instant::now();
        let imp_out = run_ctl(
            &sock,
            &[
                "--json",
                "volumes",
                "import",
                "bench-repo",
                repo_dir.to_str().unwrap(),
            ],
        )?;
        let imp_ms = imp_t0.elapsed().as_secs_f64() * 1000.0;
        let imp_val: serde_json::Value =
            serde_json::from_str(&imp_out).map_err(|e| format!("parse import json: {e}"))?;
        let entries = imp_val["entries"].as_u64().unwrap_or(0);
        let bytes = imp_val["bytes"].as_u64().unwrap_or(0);
        let fps = (entries as f64) / (imp_ms / 1000.0).max(0.001);
        println!(
            "[BENCH] import: entries={entries} bytes={bytes} wall={imp_ms:.1}ms rate={fps:.0} entries/s"
        );

        // Modify 1 file and add 1 file on a branch, then measure diff.
        let br_path = match call_unix(
            &sock,
            &ControlRequest::BranchVolume {
                volume: "bench-repo".into(),
                branch_id: "b-diff".into(),
                intent: BranchIntent::Commit,
                workspace: WorkspaceReq {
                    id: "ws-bench-diff".into(),
                    integrity: Integrity::Trusted,
                    egress: EgressClass::None,
                    mounts: vec![MountSpec {
                        volume_id: "bench-repo".into(),
                        intent: MountIntent::BranchCommit,
                        branch_id: Some("b-diff".into()),
                    }],
                    secrets: vec![],
                },
                override_grant: None,
            },
        )
        .map_err(|e| format!("branch bench-repo: {e}"))?
        {
            ControlResponse::Ok {
                result: ControlResult::BranchVolume { path, .. },
            } => std::path::PathBuf::from(path),
            other => return Err(format!("unexpected BranchVolume response: {other:?}")),
        };
        fs::write(
            br_path.join("pkg-00/src/mod_00000.rs"),
            b"pub fn updated() {}\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(br_path.join("new_file.txt"), b"added\n").map_err(|e| e.to_string())?;
        let diff_t0 = Instant::now();
        let diff_out = run_ctl(&sock, &["--json", "diff", "b-diff"])?;
        let diff_ms = diff_t0.elapsed().as_secs_f64() * 1000.0;
        let diff_val: serde_json::Value =
            serde_json::from_str(&diff_out).map_err(|e| format!("parse diff json: {e}"))?;
        let diff_count = diff_val["entries"].as_array().map_or(0, Vec::len);
        println!("[BENCH] diff: changed={diff_count} wall={diff_ms:.1}ms");

        run_ctl(
            &sock,
            &["--json", "commit", "bench-repo", "b-diff", "--declassify"],
        )?;

        let exp_dir = root.join("exported");
        let exp_t0 = Instant::now();
        let exp_out = run_ctl(
            &sock,
            &[
                "--json",
                "volumes",
                "export",
                "bench-repo",
                exp_dir.to_str().unwrap(),
            ],
        )?;
        let exp_ms = exp_t0.elapsed().as_secs_f64() * 1000.0;
        let exp_val: serde_json::Value =
            serde_json::from_str(&exp_out).map_err(|e| format!("parse export json: {e}"))?;
        let exp_entries = exp_val["entries"].as_u64().unwrap_or(0);
        println!("[BENCH] export: entries={exp_entries} wall={exp_ms:.1}ms");
    }

    if let Some(hwm_kib) = read_vm_hwm_kib() {
        println!(
            "[BENCH] peak_rss: {:.1} MiB ({hwm_kib} KiB)",
            hwm_kib as f64 / 1024.0
        );
    }

    Ok(())
}
