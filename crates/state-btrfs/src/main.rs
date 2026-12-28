#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use state_btrfs::{
    BranchIntent, BtrfsDriver, CoWDriver, DirCopyDriver, Result, StateError, StateManager,
    VolumeMode,
};

const USAGE: &str = "\
Usage:
  alembic-state --root <dir> [--driver btrfs|dir] <command> [args...]

Commands:
  init-vol <name> --mode branchable|exclusive
  snapshot <vol> <snap-id>
  branch <vol> <branch-id> [--intent commit|discard|maint] [--base <snap-id>]
  diff <vol> <branch-id>
  commit <vol> <branch-id>
  discard <vol> <branch-id>
  cleanup
  status";

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> std::result::Result<(), String> {
    let mut root: Option<PathBuf> = None;
    let mut driver = String::from("btrfs");
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let val = args.get(i).ok_or("--root requires a directory")?;
                root = Some(PathBuf::from(val));
                i += 1;
            }
            "--driver" => {
                i += 1;
                let val = args.get(i).ok_or("--driver requires btrfs|dir")?;
                driver = val.clone();
                i += 1;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => break,
        }
    }

    let root = root.ok_or_else(|| format!("missing --root <dir>\n\n{USAGE}"))?;
    let cmd = &args[i..];
    if cmd.is_empty() {
        return Err(format!("missing command\n\n{USAGE}"));
    }

    let res = match driver.as_str() {
        "btrfs" => dispatch(StateManager::open(root, BtrfsDriver), cmd),
        "dir" => dispatch(StateManager::open(root, DirCopyDriver), cmd),
        other => {
            return Err(format!(
                "unknown driver {other:?} (expected 'btrfs' or 'dir')"
            ));
        }
    };
    res.map_err(|e| e.to_string())
}

fn dispatch<D: CoWDriver>(mgr: Result<StateManager<D>>, cmd: &[String]) -> Result<()> {
    let mut mgr = mgr?;
    match cmd[0].as_str() {
        "init-vol" => {
            if cmd.len() != 4 || cmd[2] != "--mode" {
                return Err(StateError::PolicyViolation(
                    "usage: init-vol <name> --mode branchable|exclusive".into(),
                ));
            }
            let mode = match cmd[3].as_str() {
                "branchable" => VolumeMode::Branchable,
                "exclusive" => VolumeMode::Exclusive,
                other => {
                    return Err(StateError::PolicyViolation(format!(
                        "invalid mode {other:?} (expected branchable|exclusive)"
                    )));
                }
            };
            let vol = mgr.init_volume(&cmd[1], mode)?;
            println!("{}", serde_json::to_string_pretty(&vol)?);
        }
        "snapshot" => {
            if cmd.len() != 3 {
                return Err(StateError::PolicyViolation(
                    "usage: snapshot <vol> <snap-id>".into(),
                ));
            }
            let path = mgr.snapshot_ro(&cmd[1], &cmd[2])?;
            println!("{}", path.display());
        }
        "branch" => {
            if cmd.len() < 3 {
                return Err(StateError::PolicyViolation(
                    "usage: branch <vol> <branch-id> [--intent commit|discard|maint] [--base <snap-id>]".into(),
                ));
            }
            let vol = &cmd[1];
            let branch_id = &cmd[2];
            let mut intent = BranchIntent::Commit;
            let mut base: Option<String> = None;
            let mut j = 3;
            while j < cmd.len() {
                match cmd[j].as_str() {
                    "--intent" => {
                        j += 1;
                        let val = cmd.get(j).ok_or_else(|| {
                            StateError::PolicyViolation(
                                "--intent requires commit|discard|maint".into(),
                            )
                        })?;
                        intent = match val.as_str() {
                            "commit" => BranchIntent::Commit,
                            "discard" => BranchIntent::Discard,
                            "maint" => BranchIntent::Maint,
                            other => {
                                return Err(StateError::PolicyViolation(format!(
                                    "invalid intent {other:?}"
                                )));
                            }
                        };
                        j += 1;
                    }
                    "--base" => {
                        j += 1;
                        let val = cmd.get(j).ok_or_else(|| {
                            StateError::PolicyViolation("--base requires <snap-id>".into())
                        })?;
                        base = Some(val.clone());
                        j += 1;
                    }
                    other => {
                        return Err(StateError::PolicyViolation(format!(
                            "unexpected argument {other:?}"
                        )));
                    }
                }
            }
            let base_snap = match base {
                Some(b) => b,
                None => mgr
                    .status()?
                    .volumes
                    .into_iter()
                    .find(|v| v.name == *vol)
                    .map(|v| v.head)
                    .ok_or_else(|| StateError::NotFound(format!("volume {vol}")))?,
            };
            let path = mgr.branch_rw_with_intent(vol, &base_snap, branch_id, intent)?;
            println!("{}", path.display());
        }
        "diff" => {
            if cmd.len() != 3 {
                return Err(StateError::PolicyViolation(
                    "usage: diff <vol> <branch-id>".into(),
                ));
            }
            let entries = mgr.diff_branch(&cmd[1], &cmd[2])?;
            println!("{}", serde_json::to_string_pretty(&entries)?);
        }
        "commit" => {
            if cmd.len() != 3 {
                return Err(StateError::PolicyViolation(
                    "usage: commit <vol> <branch-id>".into(),
                ));
            }
            let snap = mgr.commit_branch(&cmd[1], &cmd[2])?;
            println!("{snap}");
        }
        "discard" => {
            if cmd.len() != 3 {
                return Err(StateError::PolicyViolation(
                    "usage: discard <vol> <branch-id>".into(),
                ));
            }
            let status = mgr.status()?;
            let found = status
                .branches
                .iter()
                .find(|b| b.id == cmd[2] && b.volume == cmd[1]);
            if found.is_none() {
                return Err(StateError::NotFound(format!(
                    "branch {:?} on volume {:?}",
                    cmd[2], cmd[1]
                )));
            }
            mgr.discard_branch(&cmd[2])?;
        }
        "cleanup" => {
            let report = mgr.cleanup_uncommitted()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        "status" => {
            let report = mgr.status()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        other => {
            return Err(StateError::PolicyViolation(format!(
                "unknown command {other:?}\n\n{USAGE}"
            )));
        }
    }
    Ok(())
}
