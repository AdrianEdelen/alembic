//! Off-TCB live KVM verification CLI (`redteam`, `m1-verify`, `m2-verify`).

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use alembic::RuntimeAssets;
use alembic_verify::oci::{oci_verify_assets, run_oci_verify};
use alembic_verify::verify::{run_m1_verify, run_m2_verify, run_redteam_with};
use alembic_verify::workflows::{
    run_planner_box_workflow, run_workflows, run_workstation_dogfooding,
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
}

fn parse_opts(args: &[String]) -> Result<CliOpts, String> {
    let mut opts = CliOpts {
        root: env_path("ALEMBIC_STATE_ROOT", "/var/lib/alembic"),
        driver: env::var("ALEMBIC_STATE_DRIVER").unwrap_or_else(|_| "dir".into()),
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
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    Ok(opts)
}

fn print_usage() {
    eprintln!(
        "Alembic Off-TCB Live KVM Verification CLI\n\
         Usage:\n\
         \x20 alembic-verify redteam [--root <dir>] [--driver btrfs|dir]\n\
         \x20 alembic-verify m1-verify [--root <dir>]\n\
         \x20 alembic-verify m2-verify [--root <dir>] [--driver btrfs|dir]\n\
         \x20 alembic-verify oci-verify [--root <dir>] [--driver btrfs|dir]\n\
         \x20 alembic-verify workflows [--root <dir>] [--driver btrfs|dir]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        print_usage();
        return ExitCode::from(1);
    };

    let assets = RuntimeAssets::from_env();
    match cmd.as_str() {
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
