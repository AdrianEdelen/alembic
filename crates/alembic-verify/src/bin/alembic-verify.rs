//! Off-TCB live KVM verification CLI (`demo`, `check`, `redteam`, `m1-verify`, `m2-verify`, `oci-verify`, `workflows`).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use alembic::{CommitPolicy, RuntimeAssets, WorkspaceOutcome, format_diff_line};
use alembic_gatekeeper::{SystemSpec, admit_workspace};
use alembic_verify::bench::run_bench;
use alembic_verify::demo::run_stage1_demo;
use alembic_verify::oci::{oci_verify_assets, run_oci_verify};
use alembic_verify::verify::{run_m1_verify, run_m2_verify, run_redteam_with};
use alembic_verify::workflows::{
    run_open_harness_workflow, run_planner_box_workflow, run_workflows, run_workstation_dogfooding,
};
use state_btrfs::{BtrfsDriver, DirCopyDriver};

fn env_path(key: &str, default: &str) -> PathBuf {
    env::var_os(key)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

struct CliOpts {
    root: PathBuf,
    driver: String,
    policy: CommitPolicy,
}

fn parse_opts(args: &[String]) -> Result<CliOpts, String> {
    let mut opts = CliOpts {
        root: env_path("ALEMBIC_STATE_ROOT", "/var/lib/alembic"),
        driver: env::var("ALEMBIC_STATE_DRIVER").unwrap_or_else(|_| "dir".into()),
        policy: CommitPolicy::Commit,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" if i + 1 < args.len() => {
                opts.root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--driver" if i + 1 < args.len() => {
                opts.driver = args[i + 1].clone();
                i += 2;
            }
            "--commit" => {
                opts.policy = CommitPolicy::Commit;
                i += 1;
            }
            "--discard" => {
                opts.policy = CommitPolicy::Discard;
                i += 1;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    Ok(opts)
}

fn print_usage() {
    eprintln!(
        "Alembic Off-TCB Live KVM Verification CLI\n\
         Usage:\n\
         \x20 alembic-verify demo [--root <dir>] [--driver btrfs|dir] [--discard]\n\
         \x20 alembic-verify check <spec.json>\n\
         \x20 alembic-verify redteam [--root <dir>] [--driver btrfs|dir]\n\
         \x20 alembic-verify m1-verify [--root <dir>]\n\
         \x20 alembic-verify m2-verify [--root <dir>] [--driver btrfs|dir]\n\
         \x20 alembic-verify oci-verify [--root <dir>] [--driver btrfs|dir]\n\
         \x20 alembic-verify workflows [--root <dir>] [--driver btrfs|dir]"
    );
}

fn run_demo_cmd(
    root: &Path,
    driver: &str,
    assets: &RuntimeAssets,
    policy: CommitPolicy,
) -> Result<(), String> {
    let report = match driver {
        "btrfs" => run_stage1_demo(root, BtrfsDriver, assets, policy),
        "dir" => run_stage1_demo(root, DirCopyDriver, assets, policy),
        other => return Err(format!("unknown driver {other:?} (use btrfs or dir)")),
    }
    .map_err(|e| e.to_string())?;

    println!("=== Alembic Stage 1 Demo ===");
    println!(
        "[1/3] notes-svc over AF_VSOCK: {:?}",
        report.service_response_body
    );
    println!(
        "[2/3] Denied exfil workspace (hash={}): branches_after={}",
        report.rejected_spec_hash, report.branches_after_rejection
    );
    for r in &report.rejected_reasons {
        println!("      - {r}");
    }
    match &report.workspace_outcome {
        WorkspaceOutcome::Committed {
            branch_id,
            new_snapshot,
            exit_code,
            diff,
            ..
        } => {
            println!("      exit={exit_code}, branch={branch_id}, COMMITTED -> {new_snapshot}");
            for d in diff {
                println!("    {}", format_diff_line(d));
            }
        }
        WorkspaceOutcome::Discarded {
            branch_id,
            exit_code,
            diff,
            ..
        } => {
            println!("      exit={exit_code}, branch={branch_id}, DISCARDED (zero drift)");
            for d in diff {
                println!("    {}", format_diff_line(d));
            }
        }
        WorkspaceOutcome::Denied(d) => println!("      unexpectedly denied: {:?}", d.reasons),
    }
    println!(
        "Final HEAD: {} (hello.txt = {:?})",
        report.final_head_snapshot, report.final_hello_txt
    );
    Ok(())
}

fn run_check_cmd(path: &str) -> Result<bool, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let spec: SystemSpec = serde_json::from_str(&raw).map_err(|e| format!("parse {path}: {e}"))?;
    let decision = admit_workspace(&spec);
    if decision.admitted {
        println!("ADMIT spec_hash={}", decision.spec_hash);
        Ok(true)
    } else {
        println!("DENY spec_hash={}", decision.spec_hash);
        for r in &decision.reasons {
            println!("  - {r}");
        }
        Ok(false)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        print_usage();
        return ExitCode::from(1);
    };

    let assets = RuntimeAssets::from_env();
    match cmd.as_str() {
        "demo" => match parse_opts(rest)
            .and_then(|o| run_demo_cmd(&o.root, &o.driver, &assets, o.policy))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        "check" => match rest.first().map(String::as_str) {
            Some(path) => match run_check_cmd(path) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::from(2),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            },
            None => {
                eprintln!("usage: alembic-verify check <spec.json>");
                ExitCode::from(1)
            }
        },
        "redteam" => match parse_opts(rest).and_then(|o| match o.driver.as_str() {
            "btrfs" => run_redteam_with(&o.root, BtrfsDriver, &assets),
            "dir" => run_redteam_with(&o.root, DirCopyDriver, &assets),
            other => Err(format!("unknown driver {other:?} (use btrfs or dir)")),
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        "m1-verify" => match parse_opts(rest)
            .and_then(|o| run_m1_verify(&o.root, &assets).map_err(|e| e.to_string()))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        "m2-verify" => match parse_opts(rest).and_then(|o| {
            match o.driver.as_str() {
                "btrfs" => run_m2_verify(&o.root, BtrfsDriver, &assets),
                "dir" => run_m2_verify(&o.root, DirCopyDriver, &assets),
                other => return Err(format!("unknown driver {other:?} (use btrfs or dir)")),
            }
            .map_err(|e| e.to_string())
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        "oci-verify" => match parse_opts(rest).and_then(|o| {
            let (fetcher_rootfs, static_busybox) = oci_verify_assets();
            match o.driver.as_str() {
                "btrfs" => run_oci_verify(
                    &o.root,
                    BtrfsDriver,
                    &assets,
                    &fetcher_rootfs,
                    &static_busybox,
                ),
                "dir" => run_oci_verify(
                    &o.root,
                    DirCopyDriver,
                    &assets,
                    &fetcher_rootfs,
                    &static_busybox,
                ),
                other => Err(format!("unknown driver {other:?} (use btrfs or dir)")),
            }
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        "bench" => {
            let mut runs = 5usize;
            let mut files = 20_000usize;
            let mut filtered = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--runs" => {
                        let Some(v) = rest.get(i + 1) else {
                            eprintln!("error: --runs requires a number");
                            return ExitCode::from(2);
                        };
                        match v.parse::<usize>().ok().filter(|&n| n > 0) {
                            Some(n) => runs = n,
                            None => {
                                eprintln!("error: invalid --runs value {v:?}");
                                return ExitCode::from(2);
                            }
                        }
                        i += 2;
                    }
                    "--files" => {
                        let Some(v) = rest.get(i + 1) else {
                            eprintln!("error: --files requires a number");
                            return ExitCode::from(2);
                        };
                        match v.parse::<usize>() {
                            Ok(n) => files = n,
                            Err(_) => {
                                eprintln!("error: invalid --files value {v:?}");
                                return ExitCode::from(2);
                            }
                        }
                        i += 2;
                    }
                    _ => {
                        filtered.push(rest[i].clone());
                        i += 1;
                    }
                }
            }
            match parse_opts(&filtered).and_then(|o| match o.driver.as_str() {
                "btrfs" => run_bench(&o.root, BtrfsDriver, &assets, runs, files),
                "dir" => run_bench(&o.root, DirCopyDriver, &assets, runs, files),
                other => Err(format!("unknown driver {other:?} (use btrfs or dir)")),
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "workflows" => match parse_opts(rest).and_then(|o| {
            let (fetcher_rootfs, _) = oci_verify_assets();
            match o.driver.as_str() {
                "btrfs" => run_workflows(&o.root, BtrfsDriver, &assets)
                    .and_then(|()| {
                        run_workstation_dogfooding(&o.root.join("wf6"), BtrfsDriver, &assets)
                    })
                    .and_then(|()| {
                        run_planner_box_workflow(
                            &o.root.join("wf7"),
                            BtrfsDriver,
                            &assets,
                            &fetcher_rootfs,
                        )
                    })
                    .and_then(|()| {
                        run_open_harness_workflow(
                            &o.root.join("wf8"),
                            BtrfsDriver,
                            &assets,
                            &fetcher_rootfs,
                        )
                    }),
                "dir" => run_workflows(&o.root, DirCopyDriver, &assets)
                    .and_then(|()| {
                        run_workstation_dogfooding(&o.root.join("wf6"), DirCopyDriver, &assets)
                    })
                    .and_then(|()| {
                        run_planner_box_workflow(
                            &o.root.join("wf7"),
                            DirCopyDriver,
                            &assets,
                            &fetcher_rootfs,
                        )
                    })
                    .and_then(|()| {
                        run_open_harness_workflow(
                            &o.root.join("wf8"),
                            DirCopyDriver,
                            &assets,
                            &fetcher_rootfs,
                        )
                    }),
                other => Err(format!("unknown driver {other:?} (use btrfs or dir)")),
            }
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        "-h" | "--help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        _ => {
            print_usage();
            ExitCode::from(1)
        }
    }
}
