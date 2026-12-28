#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use alembic::{
    CommitPolicy, RuntimeAssets, VmmEphemeralRunner, WorkspaceOutcome, format_diff_line,
    run_gated_workspace, run_stage1_demo,
};
use alembic_gatekeeper::{SystemSpec, admit_workspace};
use state_btrfs::{BtrfsDriver, DirCopyDriver, StateManager};

fn env_path(key: &str, default: &str) -> PathBuf {
    env::var_os(key)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn default_assets() -> RuntimeAssets {
    RuntimeAssets {
        kernel: env_path("ALEMBIC_KERNEL", "/opt/alembic/bzImage"),
        initramfs: env::var_os("ALEMBIC_INITRAMFS")
            .map(PathBuf::from)
            .or_else(|| {
                let p = PathBuf::from("/opt/alembic/guest-initramfs.cpio.gz");
                p.exists().then_some(p)
            }),
        notes_svc_rootfs: env_path("ALEMBIC_FFI_NOTES_SVC", "/opt/alembic/ffi-notes-svc"),
        workspace_rootfs: env_path(
            "ALEMBIC_FFI_WORKSPACE",
            "/opt/alembic/ffi-workspace-busybox",
        ),
        sqlite_rootfs: env_path("ALEMBIC_FFI_SQLITE", "/opt/alembic/ffi-sqlite"),
        cloud_hypervisor_bin: env_path("ALEMBIC_CLOUD_HYPERVISOR", "cloud-hypervisor"),
        virtiofsd_bin: env_path("ALEMBIC_VIRTIOFSD", "virtiofsd"),
    }
}

struct CliOpts {
    root: PathBuf,
    driver: String,
    policy: CommitPolicy,
    spec: Option<String>,
    command: Vec<String>,
}

fn parse_opts(args: &[String], default_policy: CommitPolicy) -> Result<CliOpts, String> {
    let mut opts = CliOpts {
        root: env_path("ALEMBIC_STATE_ROOT", "/var/lib/alembic"),
        driver: env::var("ALEMBIC_STATE_DRIVER").unwrap_or_else(|_| "dir".into()),
        policy: default_policy,
        spec: None,
        command: Vec::new(),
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
            "--spec" if i + 1 < args.len() => {
                opts.spec = Some(args[i + 1].clone());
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
            "--" => {
                opts.command = args[i + 1..].to_vec();
                break;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    Ok(opts)
}

fn print_usage() {
    eprintln!(
        "Alembic Layer 1 Supervisor CLI\n\
         Usage:\n\
         \x20 alembic demo [--root <dir>] [--driver btrfs|dir] [--discard]\n\
         \x20 alembic check <spec.json>\n\
         \x20 alembic run-workspace --spec <spec.json> [--root <dir>] [--driver btrfs|dir] [--commit|--discard] -- <cmd...>\n\
         \x20 alembic headless [--root <dir>] [--driver btrfs|dir]\n\
         \x20 alembic shell [--root <dir>] [--driver btrfs|dir]"
    );
}

fn run_demo_cmd(root: &Path, driver: &str, policy: CommitPolicy) -> Result<(), String> {
    let assets = default_assets();
    let report = match driver {
        "btrfs" => run_stage1_demo(root, BtrfsDriver, &assets, policy),
        "dir" => run_stage1_demo(root, DirCopyDriver, &assets, policy),
        other => return Err(format!("unknown driver {other:?} (use btrfs or dir)")),
    }
    .map_err(|e| e.to_string())?;

    println!("=== Alembic Stage 1 Minimal Vertical Slice ===");
    println!("[1/3] Permanent zero-NIC FFI service (notes-svc via vsock):");
    println!("      GET /hello.txt -> {:?}", report.service_response_body);
    println!("[2/3] Policy-violating workspace (untrusted + sensitive + unrestricted):");
    println!(
        "      DENIED before launch (spec_hash={})",
        report.rejected_spec_hash
    );
    for reason in &report.rejected_reasons {
        println!("      reason: {reason}");
    }
    println!(
        "      branches created after rejection: {}",
        report.branches_after_rejection
    );
    println!("[3/3] Compliant ephemeral workspace (egress=none, branch_commit):");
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

fn run_shell(root: &Path, driver: &str) -> Result<(), String> {
    println!(
        "Alembic Layer 1 Console (root={}, driver={driver})",
        root.display()
    );
    println!("Commands: help | status | demo | demo-discard | check <spec.json> | quit");
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    loop {
        print!("alembic> ");
        let _ = stdout.flush();
        let mut line = String::new();
        if stdin
            .lock()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            break;
        }
        match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            [] => continue,
            ["help"] => {
                println!("  status | demo | demo-discard | check <spec.json> | quit | poweroff")
            }
            ["quit" | "exit" | "poweroff"] => break,
            ["status"] => {
                let rep = match driver {
                    "btrfs" => StateManager::open(root, BtrfsDriver).and_then(|mut s| s.status()),
                    _ => StateManager::open(root, DirCopyDriver).and_then(|mut s| s.status()),
                };
                match rep {
                    Ok(st) => println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default()),
                    Err(e) => eprintln!("error: {e}"),
                }
            }
            ["demo"] => {
                if let Err(e) = run_demo_cmd(root, driver, CommitPolicy::Commit) {
                    eprintln!("demo failed: {e}");
                }
            }
            ["demo-discard"] => {
                if let Err(e) = run_demo_cmd(root, driver, CommitPolicy::Discard) {
                    eprintln!("demo-discard failed: {e}");
                }
            }
            ["check", file] => {
                if let Err(e) = run_check_cmd(file) {
                    eprintln!("check failed: {e}");
                }
            }
            _ => eprintln!("unknown command; type 'help'"),
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        print_usage();
        return ExitCode::from(1);
    };

    match cmd.as_str() {
        "demo" => match parse_opts(rest, CommitPolicy::Commit)
            .and_then(|o| run_demo_cmd(&o.root, &o.driver, o.policy))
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
                eprintln!("usage: alembic check <spec.json>");
                ExitCode::from(1)
            }
        },
        "run-workspace" => {
            let opts = match parse_opts(rest, CommitPolicy::Discard) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(1);
                }
            };
            let Some(sp) = opts.spec else {
                eprintln!("--spec <file.json> is required");
                return ExitCode::from(1);
            };
            let spec: SystemSpec = match fs::read_to_string(&sp)
                .map_err(|e| format!("read {sp}: {e}"))
                .and_then(|r| serde_json::from_str(&r).map_err(|e| format!("parse {sp}: {e}")))
            {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(1);
                }
            };
            let runner = VmmEphemeralRunner {
                assets: default_assets(),
                runtime_dir: opts.root.join("runtime-workspace"),
                read_only_state: false,
            };
            let outcome = match opts.driver.as_str() {
                "btrfs" => StateManager::open(&opts.root, BtrfsDriver)
                    .map_err(|e| e.to_string())
                    .and_then(|mut s| {
                        run_gated_workspace(
                            &mut s,
                            &runner,
                            &spec,
                            &opts.command,
                            opts.policy,
                            Duration::from_secs(30),
                        )
                        .map_err(|e| e.to_string())
                    }),
                "dir" => StateManager::open(&opts.root, DirCopyDriver)
                    .map_err(|e| e.to_string())
                    .and_then(|mut s| {
                        run_gated_workspace(
                            &mut s,
                            &runner,
                            &spec,
                            &opts.command,
                            opts.policy,
                            Duration::from_secs(30),
                        )
                        .map_err(|e| e.to_string())
                    }),
                other => Err(format!("unknown driver {other:?}")),
            };
            match outcome {
                Ok(WorkspaceOutcome::Denied(d)) => {
                    println!("DENY spec_hash={}", d.spec_hash);
                    for r in d.reasons {
                        println!("  - {r}");
                    }
                    ExitCode::from(2)
                }
                Ok(WorkspaceOutcome::Committed {
                    new_snapshot, diff, ..
                }) => {
                    println!("COMMITTED {new_snapshot}");
                    for d in diff {
                        println!("{}", format_diff_line(&d));
                    }
                    ExitCode::SUCCESS
                }
                Ok(WorkspaceOutcome::Discarded {
                    branch_id, diff, ..
                }) => {
                    println!("DISCARDED {branch_id}");
                    for d in diff {
                        println!("{}", format_diff_line(&d));
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "headless" => {
            match parse_opts(rest, CommitPolicy::Commit).and_then(|o| match o.driver.as_str() {
                "btrfs" | "dir" => Ok(o),
                other => Err(format!("unknown driver {other:?} (use btrfs or dir)")),
            }) {
                Ok(_opts) => {
                    println!("ALEMBIC_SLOT_RUNTIME_READY=1");
                    let _ = io::stdout().flush();
                    loop {
                        std::thread::sleep(Duration::from_secs(3600));
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "shell" => match parse_opts(rest, CommitPolicy::Commit)
            .and_then(|o| run_shell(&o.root, &o.driver))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        _ => {
            print_usage();
            ExitCode::from(1)
        }
    }
}
