//! Minimal, GUI-wrappable workstation CLI library for the Alembic Control API.

#![forbid(unsafe_code)]

mod ignore;

use std::env;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use alembic_control_api::{
    ControlRequest, ControlResponse, ControlResult, EgressTarget, ErrorCode, ImportFrame,
    MAX_SECRET_BYTES, SecretSummary, call_unix, call_unix_agent, call_unix_export,
    call_unix_import, call_unix_streaming,
};
use alembic_gatekeeper::persist::{O_NOFOLLOW, atomic_write_bytes};
use alembic_gatekeeper::{
    EgressClass, HostPolicy, Integrity, MAX_ID_LEN, MountIntent, MountSpec, OverrideGrant,
    Sensitivity, WorkspaceReq, decode_hex_array, decode_hex_vec, encode_hex, sign_override_grant,
    validate_id,
};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use state_btrfs::{
    Branch, BranchIntent, DiffEntry, Lease, MAX_TREE_DEPTH, STREAM_CHUNK_BYTES, Snapshot, Volume,
    VolumeMode, open_regular_nofollow, validate_rel_path_strict,
};
use zeroize::Zeroizing;

use crate::ignore::IgnoreMatcher;

pub use alembic_control_api::DEFAULT_CONTROL_SOCKET;
const MAX_SECRET_VALUE_BYTES: usize = MAX_SECRET_BYTES;

static BRANCH_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Io(String),
    Rpc {
        code: ErrorCode,
        message: String,
        spec_hash: Option<String>,
        reasons: Vec<String>,
    },
    PolicyDenied(String),
    PolicyDeniedPrinted,
    AgentExited {
        session_id: String,
        exit_code: i32,
    },
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "{msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Rpc { code, message, .. } => {
                write!(f, "control API error ({code:?}): {message}")
            }
            Self::PolicyDenied(msg) => write!(f, "policy denied: {msg}"),
            Self::PolicyDeniedPrinted => write!(f, "policy denied"),
            Self::AgentExited {
                session_id,
                exit_code,
            } => write!(f, "agent session {session_id} exited with code {exit_code}"),
        }
    }
}

fn sanitize_for_terminal(s: &str) -> String {
    let mut san = alembic_vmm::PtySanitizer::new();
    String::from_utf8_lossy(&san.push(s.as_bytes())).into_owned()
}

impl std::error::Error for CliError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalOpts {
    pub socket: PathBuf,
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptChoice {
    Ask,
    Yes,
    No,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Status,
    VolumesList,
    VolumesInit {
        name: String,
        mode: VolumeMode,
        sensitivity: Sensitivity,
        integrity: Integrity,
    },
    VolumesImport {
        volume: String,
        host_dir: PathBuf,
        excludes: Vec<String>,
        no_gitignore: bool,
        max_bytes: Option<u64>,
        max_entries: Option<usize>,
    },
    VolumesExport {
        volume: String,
        dest_dir: PathBuf,
        snapshot: Option<String>,
    },
    Diff {
        branch_id: String,
    },
    Commit {
        volume: String,
        branch_id: String,
        declassify: bool,
    },
    SecretList,
    SecretSet {
        id: String,
        consumer_id: String,
        value_file: Option<PathBuf>,
    },
    SecretRemove {
        id: String,
    },
    Label {
        volume: String,
        sensitivity: Sensitivity,
        integrity: Integrity,
    },
    Run {
        volume: String,
        branch_id: Option<String>,
        workspace_id: Option<String>,
        egress: EgressClass,
        egress_allow: Vec<EgressTarget>,
        integrity: Integrity,
        secrets: Vec<String>,
        override_path: Option<PathBuf>,
        rootfs: Option<String>,
        timeout_secs: Option<u64>,
        choice: PromptChoice,
        declassify: bool,
        command: Vec<String>,
    },
    Rewind {
        volume: String,
        snapshot: String,
    },
    Discard {
        branch_id: String,
    },
    ImagePull {
        image_ref: String,
        alias: Option<String>,
    },
    ImageList,
    Agent {
        volumes: Vec<String>,
        rootfs: String,
        egress: EgressClass,
        ttl_secs: Option<u64>,
        command: Vec<String>,
    },
    OverrideSign {
        spec_hash: String,
        egress: EgressClass,
        expires_in: u64,
        reason: String,
        principal: String,
        signing_key_file: PathBuf,
        out_path: Option<PathBuf>,
    },
    OverrideTrustKey {
        pubkey_hex: Option<String>,
        signing_key_file: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCli {
    pub global: GlobalOpts,
    pub command: Command,
}

pub fn usage_text() -> &'static str {
    "alembicctl — Alembic Workstation Control CLI\n\
     \n\
     Global flags:\n\
       --socket <path>   Control API Unix socket (default: $ALEMBIC_CONTROL_SOCK or /run/alembic/control.sock)\n\
       --json            Emit structured JSON output\n\
     \n\
     Subcommands:\n\
       status\n\
       volumes\n\
       volumes init <name> [--mode branchable|exclusive] [--sensitivity sensitive|public] [--integrity trusted|untrusted]\n\
       volumes import <vol> <host-dir> [--exclude <pattern>]... [--no-gitignore] [--max-bytes <n>] [--max-entries <n>]\n\
       volumes export <vol> <dest-dir> [--snapshot <snap>]\n\
       label <volume> --sensitivity sensitive|public --integrity trusted|untrusted\n\
       run --volume <vol> [--branch <id>] [--workspace-id <id>] [--egress none|restricted:<policy>|unrestricted]\n\
           [--egress-allow <host:port>]... [--integrity untrusted|trusted] [--secret <id>]...\n\
           [--override <grant.json>] [--rootfs <alias>] [--timeout <secs>] [--yes|--no] [--declassify] -- <cmd...>\n\
       diff <branch-id>\n\
       commit <volume> <branch-id> [--declassify]\n\
       rewind <volume> <snapshot>\n\
       discard <branch-id>\n\
       secret list\n\
       secret set <id> --consumer <workspace-id> [--value-file <path>]\n\
       secret rm <id>\n\
       image pull <ref> [--name <alias>]\n\
       image ls\n\
       agent --volume <vol>... --rootfs <alias> [--egress none|restricted:<policy>] [--ttl <secs>] [-- <cmd...>]\n\
       override sign --spec-hash <sha256> --egress none|restricted:<policy>|unrestricted\n\
           --expires-in <secs> --reason <text> --principal <name> --signing-key-file <path> [--out <grant.json>]\n\
       override trust-key (--pubkey-hex <hex> | --signing-key-file <path>)\n"
}

fn default_socket_path() -> PathBuf {
    env::var_os("ALEMBIC_CONTROL_SOCK")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROL_SOCKET))
}

fn take_opt_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, CliError> {
    if let Some((_, val)) = args[*idx].split_once('=') {
        *idx += 1;
        return Ok(val.to_string());
    }
    if *idx + 1 >= args.len() {
        return Err(CliError::Usage(format!("missing value for {flag}")));
    }
    let val = args[*idx + 1].clone();
    *idx += 2;
    Ok(val)
}

fn parse_mode(s: &str) -> Result<VolumeMode, CliError> {
    match s {
        "branchable" => Ok(VolumeMode::Branchable),
        "exclusive" => Ok(VolumeMode::Exclusive),
        other => Err(CliError::Usage(format!(
            "invalid mode '{other}' (expected 'branchable' or 'exclusive')"
        ))),
    }
}

fn parse_sensitivity(s: &str) -> Result<Sensitivity, CliError> {
    match s {
        "sensitive" => Ok(Sensitivity::Sensitive),
        "public" => Ok(Sensitivity::Public),
        other => Err(CliError::Usage(format!(
            "invalid sensitivity '{other}' (expected 'sensitive' or 'public')"
        ))),
    }
}

fn parse_integrity(s: &str) -> Result<Integrity, CliError> {
    match s {
        "trusted" => Ok(Integrity::Trusted),
        "untrusted" => Ok(Integrity::Untrusted),
        other => Err(CliError::Usage(format!(
            "invalid integrity '{other}' (expected 'trusted' or 'untrusted')"
        ))),
    }
}

fn parse_egress_allow(s: &str) -> Result<EgressTarget, CliError> {
    let (host, port_str) = s.rsplit_once(':').ok_or_else(|| {
        CliError::Usage(format!(
            "invalid --egress-allow '{s}' (expected <host:port>)"
        ))
    })?;
    if host.is_empty() {
        return Err(CliError::Usage(format!(
            "invalid --egress-allow '{s}': empty host"
        )));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|e| CliError::Usage(format!("invalid port in --egress-allow '{s}': {e}")))?;
    if port == 0 {
        return Err(CliError::Usage(format!(
            "invalid --egress-allow '{s}': port must be > 0"
        )));
    }
    Ok(EgressTarget {
        host: host.to_string(),
        port,
        allow_connect: true,
    })
}

pub fn parse_egress(s: &str) -> Result<EgressClass, CliError> {
    if s == "none" {
        return Ok(EgressClass::None);
    }
    if s == "unrestricted" {
        return Ok(EgressClass::Unrestricted);
    }
    if let Some(policy_id) = s.strip_prefix("restricted:") {
        if policy_id.is_empty() {
            return Err(CliError::Usage(
                "restricted egress requires non-empty policy id (restricted:<policy>)".into(),
            ));
        }
        return Ok(EgressClass::Restricted {
            policy_id: policy_id.to_string(),
        });
    }
    Err(CliError::Usage(format!(
        "invalid egress '{s}' (expected 'none', 'restricted:<policy>', or 'unrestricted')"
    )))
}

fn extract_global_flags(args: &[String]) -> Result<(GlobalOpts, Vec<String>), CliError> {
    let mut global = GlobalOpts {
        socket: default_socket_path(),
        json: false,
    };
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            rest.extend_from_slice(&args[i..]);
            break;
        }
        if arg == "--json" {
            global.json = true;
            i += 1;
            continue;
        }
        if arg == "--socket" || arg.starts_with("--socket=") {
            let val = take_opt_value(args, &mut i, "--socket")?;
            global.socket = PathBuf::from(val);
            continue;
        }
        rest.push(args[i].clone());
        i += 1;
    }
    Ok((global, rest))
}

pub fn parse_cli(args: &[String]) -> Result<ParsedCli, CliError> {
    let (global, rest) = extract_global_flags(args)?;
    if rest.is_empty() || matches!(rest[0].as_str(), "-h" | "--help" | "help") {
        return Ok(ParsedCli {
            global,
            command: Command::Help,
        });
    }

    let command = match rest[0].as_str() {
        "status" => {
            if rest.len() > 1 {
                return Err(CliError::Usage(format!(
                    "unexpected argument for status: {}",
                    rest[1]
                )));
            }
            Command::Status
        }
        "volumes" => parse_volumes_cmd(&rest[1..])?,
        "label" => parse_label_cmd(&rest[1..])?,
        "run" => parse_run_cmd(&rest[1..])?,
        "diff" => parse_diff_cmd(&rest[1..])?,
        "commit" => parse_commit_cmd(&rest[1..])?,
        "rewind" => parse_rewind_cmd(&rest[1..])?,
        "discard" => parse_discard_cmd(&rest[1..])?,
        "secret" => parse_secret_cmd(&rest[1..])?,
        "image" => parse_image_cmd(&rest[1..])?,
        "agent" => parse_agent_cmd(&rest[1..])?,
        "override" => parse_override_cmd(&rest[1..])?,
        other => {
            return Err(CliError::Usage(format!(
                "unknown subcommand '{other}' (run with --help for usage)"
            )));
        }
    };

    Ok(ParsedCli { global, command })
}

fn parse_volumes_cmd(args: &[String]) -> Result<Command, CliError> {
    if args.is_empty() || (args.len() == 1 && args[0] == "list") {
        return Ok(Command::VolumesList);
    }
    if args[0] == "import" {
        let mut positionals = Vec::new();
        let mut excludes = Vec::new();
        let mut no_gitignore = false;
        let mut max_bytes = None;
        let mut max_entries = None;
        let mut i = 1;
        while i < args.len() {
            let a = args[i].as_str();
            if a == "--exclude" || a.starts_with("--exclude=") {
                excludes.push(take_opt_value(args, &mut i, "--exclude")?);
            } else if a == "--no-gitignore" {
                no_gitignore = true;
                i += 1;
            } else if a == "--max-bytes" || a.starts_with("--max-bytes=") {
                let raw = take_opt_value(args, &mut i, "--max-bytes")?;
                let val = raw.parse::<u64>().ok().filter(|&n| n > 0).ok_or_else(|| {
                    CliError::Usage(format!(
                        "invalid --max-bytes '{raw}' (expected positive integer)"
                    ))
                })?;
                max_bytes = Some(val);
            } else if a == "--max-entries" || a.starts_with("--max-entries=") {
                let raw = take_opt_value(args, &mut i, "--max-entries")?;
                let val = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(|| {
                        CliError::Usage(format!(
                            "invalid --max-entries '{raw}' (expected positive integer)"
                        ))
                    })?;
                max_entries = Some(val);
            } else if a.starts_with('-') {
                return Err(CliError::Usage(format!(
                    "unknown flag for volumes import: {a}"
                )));
            } else {
                positionals.push(args[i].clone());
                i += 1;
            }
        }
        if positionals.len() != 2 {
            return Err(CliError::Usage(
                "volumes import requires <vol> <host-dir>".into(),
            ));
        }
        return Ok(Command::VolumesImport {
            volume: positionals[0].clone(),
            host_dir: PathBuf::from(&positionals[1]),
            excludes,
            no_gitignore,
            max_bytes,
            max_entries,
        });
    }
    if args[0] == "export" {
        let mut positionals = Vec::new();
        let mut snapshot = None;
        let mut i = 1;
        while i < args.len() {
            let a = args[i].as_str();
            if a == "--snapshot" || a.starts_with("--snapshot=") {
                snapshot = Some(take_opt_value(args, &mut i, "--snapshot")?);
            } else if a.starts_with('-') {
                return Err(CliError::Usage(format!(
                    "unknown flag for volumes export: {a}"
                )));
            } else {
                positionals.push(args[i].clone());
                i += 1;
            }
        }
        if positionals.len() != 2 {
            return Err(CliError::Usage(
                "volumes export requires <vol> <dest-dir>".into(),
            ));
        }
        return Ok(Command::VolumesExport {
            volume: positionals[0].clone(),
            dest_dir: PathBuf::from(&positionals[1]),
            snapshot,
        });
    }
    if args[0] != "init" {
        return Err(CliError::Usage(format!(
            "unknown volumes subcommand '{}' (expected 'init', 'import', 'export', or no args to list)",
            args[0]
        )));
    }
    let mut name: Option<String> = None;
    let mut mode = VolumeMode::Branchable;
    let mut sensitivity = Sensitivity::default();
    let mut integrity = Integrity::default();
    let mut i = 1;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--mode" || a.starts_with("--mode=") {
            mode = parse_mode(&take_opt_value(args, &mut i, "--mode")?)?;
        } else if a == "--sensitivity" || a.starts_with("--sensitivity=") {
            sensitivity = parse_sensitivity(&take_opt_value(args, &mut i, "--sensitivity")?)?;
        } else if a == "--integrity" || a.starts_with("--integrity=") {
            integrity = parse_integrity(&take_opt_value(args, &mut i, "--integrity")?)?;
        } else if a.starts_with('-') {
            return Err(CliError::Usage(format!(
                "unknown flag for volumes init: {a}"
            )));
        } else if name.is_none() {
            name = Some(args[i].clone());
            i += 1;
        } else {
            return Err(CliError::Usage(format!(
                "unexpected positional argument for volumes init: {a}"
            )));
        }
    }
    let name = name.ok_or_else(|| CliError::Usage("volumes init requires <name>".into()))?;
    Ok(Command::VolumesInit {
        name,
        mode,
        sensitivity,
        integrity,
    })
}

fn parse_label_cmd(args: &[String]) -> Result<Command, CliError> {
    let mut volume: Option<String> = None;
    let mut sensitivity: Option<Sensitivity> = None;
    let mut integrity: Option<Integrity> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--sensitivity" || a.starts_with("--sensitivity=") {
            sensitivity = Some(parse_sensitivity(&take_opt_value(
                args,
                &mut i,
                "--sensitivity",
            )?)?);
        } else if a == "--integrity" || a.starts_with("--integrity=") {
            integrity = Some(parse_integrity(&take_opt_value(
                args,
                &mut i,
                "--integrity",
            )?)?);
        } else if a.starts_with('-') {
            return Err(CliError::Usage(format!("unknown flag for label: {a}")));
        } else if volume.is_none() {
            volume = Some(args[i].clone());
            i += 1;
        } else {
            return Err(CliError::Usage(format!(
                "unexpected positional argument for label: {a}"
            )));
        }
    }
    Ok(Command::Label {
        volume: volume.ok_or_else(|| CliError::Usage("label requires <volume>".into()))?,
        sensitivity: sensitivity.ok_or_else(|| {
            CliError::Usage("label requires --sensitivity sensitive|public".into())
        })?,
        integrity: integrity.ok_or_else(|| {
            CliError::Usage("label requires --integrity trusted|untrusted".into())
        })?,
    })
}

fn parse_run_cmd(args: &[String]) -> Result<Command, CliError> {
    let mut volume: Option<String> = None;
    let mut branch_id: Option<String> = None;
    let mut workspace_id: Option<String> = None;
    let mut egress = EgressClass::None;
    let mut egress_allow: Vec<EgressTarget> = Vec::new();
    let mut integrity = Integrity::Untrusted;
    let mut secrets: Vec<String> = Vec::new();
    let mut override_path: Option<PathBuf> = None;
    let mut rootfs: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut yes = false;
    let mut no = false;
    let mut declassify = false;
    let mut command: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            command = args[i + 1..].to_vec();
            break;
        } else if a == "--volume" || a.starts_with("--volume=") {
            volume = Some(take_opt_value(args, &mut i, "--volume")?);
        } else if a == "--branch" || a.starts_with("--branch=") {
            branch_id = Some(take_opt_value(args, &mut i, "--branch")?);
        } else if a == "--workspace-id" || a.starts_with("--workspace-id=") {
            let id = take_opt_value(args, &mut i, "--workspace-id")?;
            if id.is_empty() {
                return Err(CliError::Usage("--workspace-id must be non-empty".into()));
            }
            workspace_id = Some(id);
        } else if a == "--egress" || a.starts_with("--egress=") {
            egress = parse_egress(&take_opt_value(args, &mut i, "--egress")?)?;
        } else if a == "--egress-allow" || a.starts_with("--egress-allow=") {
            egress_allow.push(parse_egress_allow(&take_opt_value(
                args,
                &mut i,
                "--egress-allow",
            )?)?);
        } else if a == "--integrity" || a.starts_with("--integrity=") {
            integrity = parse_integrity(&take_opt_value(args, &mut i, "--integrity")?)?;
        } else if a == "--secret" || a.starts_with("--secret=") {
            let sec = take_opt_value(args, &mut i, "--secret")?;
            if sec.is_empty() {
                return Err(CliError::Usage("--secret requires a non-empty id".into()));
            }
            secrets.push(sec);
        } else if a == "--override" || a.starts_with("--override=") {
            override_path = Some(PathBuf::from(take_opt_value(args, &mut i, "--override")?));
        } else if a == "--rootfs" || a.starts_with("--rootfs=") {
            let alias = take_opt_value(args, &mut i, "--rootfs")?;
            validate_id(&alias).map_err(|e| {
                CliError::Usage(format!(
                    "invalid --rootfs alias '{alias}' (raw host paths are disallowed): {e}"
                ))
            })?;
            rootfs = Some(alias);
        } else if a == "--timeout" || a.starts_with("--timeout=") {
            let raw = take_opt_value(args, &mut i, "--timeout")?;
            let secs = raw.parse::<u64>().ok().filter(|&s| s > 0).ok_or_else(|| {
                CliError::Usage(format!(
                    "invalid --timeout '{raw}' (expected positive integer seconds)"
                ))
            })?;
            timeout_secs = Some(secs);
        } else if a == "--yes" {
            yes = true;
            i += 1;
        } else if a == "--no" {
            no = true;
            i += 1;
        } else if a == "--declassify" {
            declassify = true;
            i += 1;
        } else {
            return Err(CliError::Usage(format!(
                "unknown argument for run: {a} (use -- <cmd...> for guest command)"
            )));
        }
    }

    if yes && no {
        return Err(CliError::Usage(
            "--yes and --no are mutually exclusive".into(),
        ));
    }
    let choice = if yes {
        PromptChoice::Yes
    } else if no {
        PromptChoice::No
    } else {
        PromptChoice::Ask
    };
    let volume = volume.ok_or_else(|| CliError::Usage("run requires --volume <vol>".into()))?;
    if command.is_empty() {
        return Err(CliError::Usage(
            "run requires a guest command after '--'".into(),
        ));
    }

    Ok(Command::Run {
        volume,
        branch_id,
        workspace_id,
        egress,
        egress_allow,
        integrity,
        secrets,
        override_path,
        rootfs,
        timeout_secs,
        choice,
        declassify,
        command,
    })
}

fn parse_diff_cmd(args: &[String]) -> Result<Command, CliError> {
    if args.len() != 1 || args[0].starts_with('-') {
        return Err(CliError::Usage(
            "diff requires exactly one argument: <branch-id>".into(),
        ));
    }
    Ok(Command::Diff {
        branch_id: args[0].clone(),
    })
}

fn parse_secret_cmd(args: &[String]) -> Result<Command, CliError> {
    if args.is_empty() {
        return Err(CliError::Usage(
            "secret requires subcommand: 'list', 'set', or 'rm'".into(),
        ));
    }
    match args[0].as_str() {
        "list" | "ls" => {
            if args.len() > 1 {
                return Err(CliError::Usage(format!(
                    "unexpected argument for secret list: {}",
                    args[1]
                )));
            }
            Ok(Command::SecretList)
        }
        "rm" | "remove" => {
            if args.len() != 2 || args[1].starts_with('-') {
                return Err(CliError::Usage(
                    "secret rm requires exactly one argument: <id>".into(),
                ));
            }
            Ok(Command::SecretRemove {
                id: args[1].clone(),
            })
        }
        "set" => {
            let mut id: Option<String> = None;
            let mut consumer_id: Option<String> = None;
            let mut value_file: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--consumer" || a.starts_with("--consumer=") {
                    consumer_id = Some(take_opt_value(args, &mut i, "--consumer")?);
                } else if a == "--value-file" || a.starts_with("--value-file=") {
                    value_file = Some(PathBuf::from(take_opt_value(args, &mut i, "--value-file")?));
                } else if a.starts_with('-') {
                    return Err(CliError::Usage(format!(
                        "unknown flag for secret set: {a} (secret values must be passed via stdin or --value-file, never argv)"
                    )));
                } else if id.is_none() {
                    id = Some(args[i].clone());
                    i += 1;
                } else {
                    return Err(CliError::Usage(format!(
                        "unexpected positional argument for secret set: {a}"
                    )));
                }
            }
            Ok(Command::SecretSet {
                id: id.ok_or_else(|| CliError::Usage("secret set requires <id>".into()))?,
                consumer_id: consumer_id.ok_or_else(|| {
                    CliError::Usage("secret set requires --consumer <workspace-id>".into())
                })?,
                value_file,
            })
        }
        other => Err(CliError::Usage(format!(
            "unknown secret subcommand '{other}' (expected 'list', 'set', or 'rm')"
        ))),
    }
}

fn parse_rewind_cmd(args: &[String]) -> Result<Command, CliError> {
    if args.len() != 2 || args[0].starts_with('-') || args[1].starts_with('-') {
        return Err(CliError::Usage(
            "rewind requires exactly two arguments: <volume> <snapshot>".into(),
        ));
    }
    Ok(Command::Rewind {
        volume: args[0].clone(),
        snapshot: args[1].clone(),
    })
}

fn parse_discard_cmd(args: &[String]) -> Result<Command, CliError> {
    if args.len() != 1 || args[0].starts_with('-') {
        return Err(CliError::Usage(
            "discard requires exactly one argument: <branch-id>".into(),
        ));
    }
    Ok(Command::Discard {
        branch_id: args[0].clone(),
    })
}

fn parse_image_cmd(args: &[String]) -> Result<Command, CliError> {
    if args.is_empty() {
        return Err(CliError::Usage(
            "image requires subcommand: 'pull' or 'ls'".into(),
        ));
    }
    match args[0].as_str() {
        "ls" | "list" => {
            if args.len() > 1 {
                return Err(CliError::Usage(format!(
                    "unexpected argument for image ls: {}",
                    args[1]
                )));
            }
            Ok(Command::ImageList)
        }
        "pull" => {
            let mut image_ref: Option<String> = None;
            let mut alias: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--name" || a.starts_with("--name=") {
                    alias = Some(take_opt_value(args, &mut i, "--name")?);
                } else if a.starts_with('-') {
                    return Err(CliError::Usage(format!("unknown flag for image pull: {a}")));
                } else if image_ref.is_none() {
                    image_ref = Some(args[i].clone());
                    i += 1;
                } else {
                    return Err(CliError::Usage(format!(
                        "unexpected positional argument for image pull: {a}"
                    )));
                }
            }
            let image_ref = image_ref
                .ok_or_else(|| CliError::Usage("image pull requires <image-ref>".into()))?;
            Ok(Command::ImagePull { image_ref, alias })
        }
        other => Err(CliError::Usage(format!(
            "unknown image subcommand '{other}' (expected 'pull' or 'ls')"
        ))),
    }
}

fn default_image_alias(image_ref: &str) -> String {
    let tail = image_ref.rsplit('/').next().unwrap_or(image_ref);
    let base = tail.split('@').next().unwrap_or(tail);
    let mut out = String::new();
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '.');
    let chosen = if trimmed.is_empty() { "image" } else { trimmed };
    chosen.chars().take(MAX_ID_LEN).collect()
}

fn parse_commit_cmd(args: &[String]) -> Result<Command, CliError> {
    let mut positionals = Vec::new();
    let mut declassify = false;
    for a in args {
        if a == "--declassify" {
            declassify = true;
        } else if a.starts_with('-') {
            return Err(CliError::Usage(format!("unknown flag for commit: {a}")));
        } else {
            positionals.push(a.clone());
        }
    }
    if positionals.len() != 2 {
        return Err(CliError::Usage(
            "commit requires <volume> <branch-id> [--declassify]".into(),
        ));
    }
    validate_id(&positionals[0])
        .map_err(|e| CliError::Usage(format!("invalid volume {:?}: {e}", positionals[0])))?;
    validate_id(&positionals[1])
        .map_err(|e| CliError::Usage(format!("invalid branch_id {:?}: {e}", positionals[1])))?;
    Ok(Command::Commit {
        volume: positionals[0].clone(),
        branch_id: positionals[1].clone(),
        declassify,
    })
}

fn parse_agent_cmd(args: &[String]) -> Result<Command, CliError> {
    let mut volumes = Vec::new();
    let mut rootfs: Option<String> = None;
    let mut egress = EgressClass::None;
    let mut ttl_secs: Option<u64> = None;
    let mut command = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            command.extend_from_slice(&args[i + 1..]);
            break;
        }
        if a == "--volume" || a.starts_with("--volume=") {
            volumes.push(take_opt_value(args, &mut i, "--volume")?);
        } else if a == "--rootfs" || a.starts_with("--rootfs=") {
            rootfs = Some(take_opt_value(args, &mut i, "--rootfs")?);
        } else if a == "--egress" || a.starts_with("--egress=") {
            egress = parse_egress(&take_opt_value(args, &mut i, "--egress")?)?;
        } else if a == "--ttl" || a.starts_with("--ttl=") {
            let raw = take_opt_value(args, &mut i, "--ttl")?;
            let secs = raw
                .parse::<u64>()
                .map_err(|e| CliError::Usage(format!("invalid --ttl '{raw}': {e}")))?;
            if secs == 0 {
                return Err(CliError::Usage("--ttl must be > 0".into()));
            }
            ttl_secs = Some(secs);
        } else {
            return Err(CliError::Usage(format!("unknown flag for agent: {a}")));
        }
    }
    if volumes.is_empty() {
        return Err(CliError::Usage(
            "agent requires at least one --volume <vol>".into(),
        ));
    }
    for v in &volumes {
        validate_id(v).map_err(|e| CliError::Usage(format!("invalid --volume {v:?}: {e}")))?;
    }
    let rootfs = rootfs.ok_or_else(|| CliError::Usage("agent requires --rootfs <alias>".into()))?;
    validate_id(&rootfs)
        .map_err(|e| CliError::Usage(format!("invalid --rootfs alias {rootfs:?}: {e}")))?;
    if egress == EgressClass::Unrestricted {
        return Err(CliError::Usage(
            "agent forbids --egress unrestricted (use 'none' or 'restricted:<policy>')".into(),
        ));
    }
    Ok(Command::Agent {
        volumes,
        rootfs,
        egress,
        ttl_secs,
        command,
    })
}

fn parse_override_cmd(args: &[String]) -> Result<Command, CliError> {
    if args.is_empty() {
        return Err(CliError::Usage(
            "override requires subcommand: 'sign' or 'trust-key'".into(),
        ));
    }
    match args[0].as_str() {
        "sign" => {
            let mut spec_hash: Option<String> = None;
            let mut egress: Option<EgressClass> = None;
            let mut expires_in: Option<u64> = None;
            let mut reason: Option<String> = None;
            let mut principal: Option<String> = None;
            let mut signing_key_file: Option<PathBuf> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--spec-hash" || a.starts_with("--spec-hash=") {
                    spec_hash = Some(take_opt_value(args, &mut i, "--spec-hash")?);
                } else if a == "--egress" || a.starts_with("--egress=") {
                    egress = Some(parse_egress(&take_opt_value(args, &mut i, "--egress")?)?);
                } else if a == "--expires-in" || a.starts_with("--expires-in=") {
                    let raw = take_opt_value(args, &mut i, "--expires-in")?;
                    expires_in = Some(raw.parse::<u64>().map_err(|e| {
                        CliError::Usage(format!("invalid --expires-in '{raw}': {e}"))
                    })?);
                } else if a == "--reason" || a.starts_with("--reason=") {
                    reason = Some(take_opt_value(args, &mut i, "--reason")?);
                } else if a == "--principal" || a.starts_with("--principal=") {
                    principal = Some(take_opt_value(args, &mut i, "--principal")?);
                } else if a == "--signing-key-file" || a.starts_with("--signing-key-file=") {
                    signing_key_file = Some(PathBuf::from(take_opt_value(
                        args,
                        &mut i,
                        "--signing-key-file",
                    )?));
                } else if a == "--out" || a.starts_with("--out=") {
                    out_path = Some(PathBuf::from(take_opt_value(args, &mut i, "--out")?));
                } else {
                    return Err(CliError::Usage(format!(
                        "unknown flag for override sign: {a}"
                    )));
                }
            }
            let expires_in = expires_in.ok_or_else(|| {
                CliError::Usage("override sign requires --expires-in <secs>".into())
            })?;
            if expires_in == 0 {
                return Err(CliError::Usage("--expires-in must be > 0".into()));
            }
            Ok(Command::OverrideSign {
                spec_hash: spec_hash.ok_or_else(|| {
                    CliError::Usage("override sign requires --spec-hash <sha256>".into())
                })?,
                egress: egress.ok_or_else(|| {
                    CliError::Usage(
                        "override sign requires --egress none|restricted:<policy>|unrestricted"
                            .into(),
                    )
                })?,
                expires_in,
                reason: reason.ok_or_else(|| {
                    CliError::Usage("override sign requires --reason <text>".into())
                })?,
                principal: principal.ok_or_else(|| {
                    CliError::Usage("override sign requires --principal <name>".into())
                })?,
                signing_key_file: signing_key_file.ok_or_else(|| {
                    CliError::Usage("override sign requires --signing-key-file <path>".into())
                })?,
                out_path,
            })
        }
        "trust-key" => {
            let mut pubkey_hex: Option<String> = None;
            let mut signing_key_file: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--pubkey-hex" || a.starts_with("--pubkey-hex=") {
                    pubkey_hex = Some(take_opt_value(args, &mut i, "--pubkey-hex")?);
                } else if a == "--signing-key-file" || a.starts_with("--signing-key-file=") {
                    signing_key_file = Some(PathBuf::from(take_opt_value(
                        args,
                        &mut i,
                        "--signing-key-file",
                    )?));
                } else {
                    return Err(CliError::Usage(format!(
                        "unknown flag for override trust-key: {a}"
                    )));
                }
            }
            match (&pubkey_hex, &signing_key_file) {
                (Some(_), Some(_)) => Err(CliError::Usage(
                    "override trust-key accepts either --pubkey-hex or --signing-key-file, not both"
                        .into(),
                )),
                (None, None) => Err(CliError::Usage(
                    "override trust-key requires --pubkey-hex <hex> or --signing-key-file <path>"
                        .into(),
                )),
                _ => Ok(Command::OverrideTrustKey {
                    pubkey_hex,
                    signing_key_file,
                }),
            }
        }
        other => Err(CliError::Usage(format!(
            "unknown override subcommand '{other}' (expected 'sign' or 'trust-key')"
        ))),
    }
}

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Load a 32-byte Ed25519 signing seed from either a raw 32-byte file or a 64-char hex text file.
/// Enforces `O_NOFOLLOW`, regular file, and owner-only permissions (`0o077 == 0`).
pub fn load_signing_key_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, CliError> {
    use std::os::unix::fs::PermissionsExt;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| CliError::Io(format!("read signing key {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| CliError::Io(format!("stat signing key {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(CliError::Usage(format!(
            "signing key file {} must be a regular file (symlinks rejected)",
            path.display()
        )));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(CliError::Usage(format!(
            "signing key file {} must not be group/world readable (run chmod 600)",
            path.display()
        )));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(128)
        .read_to_end(&mut bytes)
        .map_err(|e| CliError::Io(format!("read signing key {}: {e}", path.display())))?;
    if bytes.len() == 32 {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes);
        return Ok(seed);
    }
    if let Ok(text) = std::str::from_utf8(&bytes)
        && let Some(seed) = decode_hex_array::<32>(text.trim())
    {
        return Ok(Zeroizing::new(seed));
    }
    Err(CliError::Usage(format!(
        "signing key file {} must be 32 raw bytes or 64 hex characters",
        path.display()
    )))
}

fn generate_branch_id() -> String {
    let seq = BRANCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() % 1_000_000_000);
    format!("b-{}-{ms}-{seq}", std::process::id())
}

fn unwrap_response(resp: ControlResponse) -> Result<ControlResult, CliError> {
    match resp {
        ControlResponse::Ok { result } => Ok(result),
        ControlResponse::Error {
            code,
            message,
            spec_hash,
            reasons,
        } => Err(CliError::Rpc {
            code,
            message,
            spec_hash,
            reasons,
        }),
        other => Err(CliError::Io(format!(
            "unexpected streaming response frame: {other:?}"
        ))),
    }
}

fn send_rpc(socket: &Path, req: &ControlRequest) -> Result<ControlResult, CliError> {
    let resp = call_unix(socket, req).map_err(|e| {
        CliError::Io(format!(
            "connect/call control socket {}: {e}",
            socket.display()
        ))
    })?;
    unwrap_response(resp)
}

struct StatusSnapshot {
    volumes: Vec<Volume>,
    snapshots: Vec<Snapshot>,
    branches: Vec<Branch>,
    policy: Option<HostPolicy>,
}

fn fetch_status_and_policy(socket: &Path) -> Result<StatusSnapshot, CliError> {
    let (volumes, snapshots, branches) = match send_rpc(socket, &ControlRequest::Status {})? {
        ControlResult::Status {
            volumes,
            snapshots,
            branches,
        } => (volumes, snapshots, branches),
        other => {
            return Err(CliError::Io(format!(
                "unexpected Status response: {other:?}"
            )));
        }
    };

    let policy = match send_rpc(socket, &ControlRequest::GetHostPolicy {}) {
        Ok(ControlResult::HostPolicy { policy }) => Some(policy),
        Ok(other) => {
            return Err(CliError::Io(format!(
                "unexpected GetHostPolicy response: {other:?}"
            )));
        }
        Err(CliError::Rpc {
            code: ErrorCode::Unauthorized,
            ..
        }) => None,
        Err(e) => return Err(e),
    };

    Ok(StatusSnapshot {
        volumes,
        snapshots,
        branches,
        policy,
    })
}

#[derive(Debug, Serialize)]
struct VolumeView {
    name: String,
    mode: VolumeMode,
    head: String,
    lease: Lease,
    sensitivity: Option<Sensitivity>,
    integrity: Option<Integrity>,
    snapshots: Vec<Snapshot>,
}

#[derive(Debug, Serialize)]
struct StatusView {
    volumes: Vec<VolumeView>,
    branches: Vec<Branch>,
    trusted_override_pubkeys_hex: Vec<String>,
    allowed_restricted_tainted_policies: Vec<String>,
}

fn build_volume_views(
    volumes: Vec<Volume>,
    snapshots: &[Snapshot],
    policy: Option<&HostPolicy>,
) -> Vec<VolumeView> {
    volumes
        .into_iter()
        .map(|v| {
            let pvol = policy.and_then(|p| p.volumes.iter().find(|pv| pv.id == v.name));
            let vol_snaps = snapshots
                .iter()
                .filter(|s| s.volume == v.name)
                .cloned()
                .collect();
            VolumeView {
                name: v.name,
                mode: v.mode,
                head: v.head,
                lease: v.lease,
                sensitivity: pvol.map(|pv| pv.sensitivity),
                integrity: pvol.map(|pv| pv.integrity),
                snapshots: vol_snaps,
            }
        })
        .collect()
}

fn fmt_mode(m: VolumeMode) -> &'static str {
    match m {
        VolumeMode::Branchable => "branchable",
        VolumeMode::Exclusive => "exclusive",
    }
}

fn fmt_sensitivity(s: Option<Sensitivity>) -> &'static str {
    match s {
        Some(Sensitivity::Sensitive) => "sensitive",
        Some(Sensitivity::Public) => "public",
        None => "unknown",
    }
}

fn fmt_integrity(i: Option<Integrity>) -> &'static str {
    match i {
        Some(Integrity::Trusted) => "trusted",
        Some(Integrity::Untrusted) => "untrusted",
        None => "unknown",
    }
}

fn fmt_lease(l: &Lease) -> String {
    match l {
        Lease::None => "none".to_string(),
        Lease::Permanent(h) => format!("permanent({h})"),
        Lease::Maint(b) => format!("maint({b})"),
    }
}

fn write_json<W: Write, T: Serialize>(out: &mut W, value: &T) -> Result<(), CliError> {
    let mut s = serde_json::to_string_pretty(value)
        .map_err(|e| CliError::Io(format!("serialize JSON: {e}")))?;
    s.push('\n');
    out.write_all(s.as_bytes())
        .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_status<W: Write>(global: &GlobalOpts, out: &mut W) -> Result<(), CliError> {
    let snap = fetch_status_and_policy(&global.socket)?;
    let vol_views = build_volume_views(snap.volumes, &snap.snapshots, snap.policy.as_ref());
    let trusted_override_pubkeys_hex = snap
        .policy
        .as_ref()
        .map(|p| p.trusted_override_pubkeys_hex.clone())
        .unwrap_or_default();
    let allowed_restricted_tainted_policies = snap
        .policy
        .as_ref()
        .map(|p| p.allowed_restricted_tainted_policies.clone())
        .unwrap_or_default();

    let view = StatusView {
        volumes: vol_views,
        branches: snap.branches,
        trusted_override_pubkeys_hex,
        allowed_restricted_tainted_policies,
    };

    if global.json {
        return write_json(out, &view);
    }

    writeln!(out, "Volumes ({}):", view.volumes.len()).map_err(|e| CliError::Io(e.to_string()))?;
    for v in &view.volumes {
        writeln!(
            out,
            "  {} mode={} head={} sensitivity={} integrity={} lease={}",
            v.name,
            fmt_mode(v.mode),
            v.head,
            fmt_sensitivity(v.sensitivity),
            fmt_integrity(v.integrity),
            fmt_lease(&v.lease)
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }

    writeln!(out, "Active branches ({}):", view.branches.len())
        .map_err(|e| CliError::Io(e.to_string()))?;
    for b in &view.branches {
        writeln!(
            out,
            "  {} volume={} base={} intent={:?} frozen={} tainted={}",
            b.id, b.volume, b.base, b.intent, b.frozen, b.tainted
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }

    writeln!(
        out,
        "Trusted override keys ({}):",
        view.trusted_override_pubkeys_hex.len()
    )
    .map_err(|e| CliError::Io(e.to_string()))?;
    for pk in &view.trusted_override_pubkeys_hex {
        writeln!(out, "  {pk}").map_err(|e| CliError::Io(e.to_string()))?;
    }

    Ok(())
}

fn handle_volumes_list<W: Write>(global: &GlobalOpts, out: &mut W) -> Result<(), CliError> {
    let snap = fetch_status_and_policy(&global.socket)?;
    let views = build_volume_views(snap.volumes, &snap.snapshots, snap.policy.as_ref());

    if global.json {
        #[derive(Serialize)]
        struct VolumesOut {
            volumes: Vec<VolumeView>,
        }
        return write_json(out, &VolumesOut { volumes: views });
    }

    if views.is_empty() {
        writeln!(out, "No volumes initialized.").map_err(|e| CliError::Io(e.to_string()))?;
        return Ok(());
    }

    for v in &views {
        writeln!(
            out,
            "{} [mode={} head={} sensitivity={} integrity={} lease={}]",
            v.name,
            fmt_mode(v.mode),
            v.head,
            fmt_sensitivity(v.sensitivity),
            fmt_integrity(v.integrity),
            fmt_lease(&v.lease)
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
        for s in &v.snapshots {
            let head_mark = if s.id == v.head { " (HEAD)" } else { "" };
            let conflict_mark = if s.retained_conflict {
                " [conflict]"
            } else {
                ""
            };
            let parent = s.parent.as_deref().unwrap_or("-");
            writeln!(
                out,
                "  snap {} parent={parent}{head_mark}{conflict_mark}",
                s.id
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
        }
    }
    Ok(())
}

fn handle_volumes_init<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    name: String,
    mode: VolumeMode,
    sensitivity: Sensitivity,
    integrity: Integrity,
) -> Result<(), CliError> {
    let vol = match send_rpc(
        &global.socket,
        &ControlRequest::InitVolume {
            name,
            mode,
            sensitivity,
            integrity,
        },
    )? {
        ControlResult::InitVolume { volume } => volume,
        other => {
            return Err(CliError::Io(format!(
                "unexpected InitVolume response: {other:?}"
            )));
        }
    };

    if global.json {
        #[derive(Serialize)]
        struct InitOut {
            volume: Volume,
            sensitivity: Sensitivity,
            integrity: Integrity,
        }
        return write_json(
            out,
            &InitOut {
                volume: vol,
                sensitivity,
                integrity,
            },
        );
    }

    writeln!(
        out,
        "Initialized volume '{}' (mode={}, head={}, sensitivity={}, integrity={})",
        vol.name,
        fmt_mode(vol.mode),
        vol.head,
        fmt_sensitivity(Some(sensitivity)),
        fmt_integrity(Some(integrity))
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_label<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    volume: String,
    sensitivity: Sensitivity,
    integrity: Integrity,
) -> Result<(), CliError> {
    let policy = match send_rpc(
        &global.socket,
        &ControlRequest::SetVolumeLabels {
            name: volume.clone(),
            sensitivity,
            integrity,
        },
    )? {
        ControlResult::HostPolicy { policy } => policy,
        other => {
            return Err(CliError::Io(format!(
                "unexpected SetVolumeLabels response: {other:?}"
            )));
        }
    };

    if global.json {
        #[derive(Serialize)]
        struct LabelOut {
            volume: String,
            sensitivity: Sensitivity,
            integrity: Integrity,
            policy: HostPolicy,
        }
        return write_json(
            out,
            &LabelOut {
                volume,
                sensitivity,
                integrity,
                policy,
            },
        );
    }

    writeln!(
        out,
        "Updated labels on '{}': sensitivity={} integrity={}",
        volume,
        fmt_sensitivity(Some(sensitivity)),
        fmt_integrity(Some(integrity))
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn handle_run<R: BufRead, W1: Write, W2: Write>(
    global: &GlobalOpts,
    stdin: &mut R,
    out: &mut W1,
    err_out: &mut W2,
    volume: String,
    branch_id: Option<String>,
    workspace_id: Option<String>,
    egress: EgressClass,
    egress_allow: Vec<EgressTarget>,
    integrity: Integrity,
    secrets: Vec<String>,
    override_path: Option<PathBuf>,
    rootfs: Option<String>,
    timeout_secs: Option<u64>,
    choice: PromptChoice,
    declassify: bool,
    command: Vec<String>,
) -> Result<(), CliError> {
    let branch_id = branch_id.unwrap_or_else(generate_branch_id);
    validate_id(&branch_id).map_err(CliError::Usage)?;
    let override_grant = match override_path {
        Some(path) => {
            let raw = fs::read_to_string(&path).map_err(|e| {
                CliError::Io(format!("read override grant {}: {e}", path.display()))
            })?;
            let grant: OverrideGrant = serde_json::from_str(&raw).map_err(|e| {
                CliError::Usage(format!("parse override grant {}: {e}", path.display()))
            })?;
            Some(grant)
        }
        None => None,
    };

    let ws_id = workspace_id.unwrap_or_else(|| {
        let candidate = format!("ws-{branch_id}");
        if candidate.len() <= MAX_ID_LEN {
            candidate
        } else {
            candidate[..MAX_ID_LEN].to_string()
        }
    });

    let workspace = WorkspaceReq {
        id: ws_id,
        integrity,
        egress,
        mounts: vec![MountSpec {
            volume_id: volume.clone(),
            intent: MountIntent::BranchCommit,
            branch_id: Some(branch_id.clone()),
        }],
        secrets,
    };

    let stream = !global.json;
    let run_req = ControlRequest::RunWorkspace {
        volume: volume.clone(),
        branch_id: branch_id.clone(),
        intent: BranchIntent::Commit,
        workspace: workspace.clone(),
        override_grant: override_grant.clone(),
        rootfs,
        egress_allow,
        command,
        timeout_secs: timeout_secs.or_else(|| {
            env::var("ALEMBIC_RUN_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&s| s > 0)
        }),
        stream,
    };

    let mut streamed_any = false;
    let mut streamed_ended_nl = true;
    let mut stream_sanitizer = alembic_vmm::PtySanitizer::new();
    let rpc_res = if stream {
        let resp = call_unix_streaming(&global.socket, &run_req, |chunk| {
            if !chunk.is_empty() {
                streamed_any = true;
                let clean = stream_sanitizer.push(chunk.as_bytes());
                if !clean.is_empty() {
                    streamed_ended_nl = clean.ends_with(b"\n");
                    let _ = out.write_all(&clean);
                    let _ = out.flush();
                }
            }
        })
        .map_err(|e| {
            CliError::Io(format!(
                "connect/call control socket {}: {e}",
                global.socket.display()
            ))
        })?;
        unwrap_response(resp)
    } else {
        send_rpc(&global.socket, &run_req)
    };

    let (exit_code, output, diff) = match rpc_res {
        Ok(ControlResult::RunWorkspace {
            exit_code,
            output,
            diff,
            ..
        }) => (exit_code, output, diff),
        Ok(other) => {
            return Err(CliError::Io(format!(
                "unexpected RunWorkspace response: {other:?}"
            )));
        }
        Err(CliError::Rpc {
            code: ErrorCode::PolicyDenied,
            message,
            spec_hash,
            reasons,
        }) => {
            let reasons = if reasons.is_empty() {
                vec![message.clone()]
            } else {
                reasons
            };

            if global.json {
                #[derive(Serialize)]
                struct DeniedOut {
                    outcome: &'static str,
                    volume: String,
                    branch_id: String,
                    spec_hash: Option<String>,
                    reasons: Vec<String>,
                    message: String,
                }
                write_json(
                    out,
                    &DeniedOut {
                        outcome: "denied",
                        volume,
                        branch_id,
                        spec_hash,
                        reasons,
                        message: message.clone(),
                    },
                )?;
                return Err(CliError::PolicyDeniedPrinted);
            } else {
                writeln!(err_out, "DENIED by Gatekeeper: {message}")
                    .map_err(|e| CliError::Io(e.to_string()))?;
                for r in &reasons {
                    writeln!(err_out, "  - {r}").map_err(|e| CliError::Io(e.to_string()))?;
                }
                if let Some(hash) = &spec_hash {
                    writeln!(err_out, "spec_hash: {hash}")
                        .map_err(|e| CliError::Io(e.to_string()))?;
                }
            }
            return Err(CliError::PolicyDenied(message));
        }
        Err(e) => return Err(e),
    };

    if !global.json {
        if streamed_any {
            if !streamed_ended_nl {
                writeln!(out).map_err(|e| CliError::Io(e.to_string()))?;
            }
        } else if !output.is_empty() {
            let clean = sanitize_for_terminal(&output);
            write!(out, "{clean}").map_err(|e| CliError::Io(e.to_string()))?;
            if !clean.ends_with('\n') {
                writeln!(out).map_err(|e| CliError::Io(e.to_string()))?;
            }
        }
        writeln!(
            out,
            "Workload exited with status {exit_code} on branch '{branch_id}' (volume '{volume}')"
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
        writeln!(out, "Outside-in diff ({} entries):", diff.len())
            .map_err(|e| CliError::Io(e.to_string()))?;
        for entry in &diff {
            writeln!(out, "  {entry}").map_err(|e| CliError::Io(e.to_string()))?;
        }
    }

    let (keep, commit_declassify) = match choice {
        PromptChoice::Yes => (true, declassify),
        PromptChoice::No => (false, false),
        PromptChoice::Ask => {
            let prompt = format!("Keep changes to '{volume}'? [Keep / Declassify / Discard]: ");
            if global.json {
                write!(err_out, "{prompt}").map_err(|e| CliError::Io(e.to_string()))?;
                err_out.flush().map_err(|e| CliError::Io(e.to_string()))?;
            } else {
                write!(out, "{prompt}").map_err(|e| CliError::Io(e.to_string()))?;
                out.flush().map_err(|e| CliError::Io(e.to_string()))?;
            }
            let mut line = String::new();
            let n = stdin
                .read_line(&mut line)
                .map_err(|e| CliError::Io(format!("read prompt response: {e}")))?;
            if n == 0 {
                (false, false)
            } else {
                match line.trim().to_ascii_lowercase().as_str() {
                    "k" | "keep" | "y" | "yes" => (true, declassify),
                    "d" | "declassify" => (true, true),
                    _ => (false, false),
                }
            }
        }
    };

    #[derive(Serialize)]
    struct RunJsonOut {
        outcome: &'static str,
        volume: String,
        branch_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        snapshot: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tainted: Option<bool>,
        declassified: bool,
        exit_code: i32,
        output: String,
        diff: Vec<DiffEntry>,
    }

    if keep {
        let (snapshot, tainted) = match send_rpc(
            &global.socket,
            &ControlRequest::CommitBranch {
                volume: volume.clone(),
                branch_id: branch_id.clone(),
                declassify: commit_declassify,
            },
        ) {
            Ok(ControlResult::CommitBranch {
                snapshot, tainted, ..
            }) => (snapshot, tainted),
            Ok(other) => {
                return Err(CliError::Io(format!(
                    "unexpected CommitBranch response: {other:?} (branch '{branch_id}' may still exist; run `alembicctl discard {branch_id}` to clean up)"
                )));
            }
            Err(CliError::Rpc {
                code,
                message,
                spec_hash,
                reasons,
            }) => {
                return Err(CliError::Rpc {
                    code,
                    message: format!(
                        "{message} (branch '{branch_id}' may still exist; inspect with `alembicctl status` or discard with `alembicctl discard {branch_id}`)"
                    ),
                    spec_hash,
                    reasons,
                });
            }
            Err(CliError::Io(msg)) => {
                return Err(CliError::Io(format!(
                    "{msg} (branch '{branch_id}' may still exist; inspect with `alembicctl status` or discard with `alembicctl discard {branch_id}`)"
                )));
            }
            Err(other) => return Err(other),
        };

        if global.json {
            return write_json(
                out,
                &RunJsonOut {
                    outcome: "committed",
                    volume,
                    branch_id,
                    snapshot: Some(snapshot),
                    tainted: Some(tainted),
                    declassified: commit_declassify && !tainted,
                    exit_code,
                    output,
                    diff,
                },
            );
        }

        if tainted {
            writeln!(
                out,
                "Committed snapshot '{snapshot}' (taint preserved: volume '{volume}' marked integrity=untrusted)"
            )
            .map_err(|e| CliError::Io(e.to_string()))
        } else if commit_declassify {
            writeln!(
                out,
                "Committed snapshot '{snapshot}' (declassified by operator: volume '{volume}' kept existing integrity)"
            )
            .map_err(|e| CliError::Io(e.to_string()))
        } else {
            writeln!(
                out,
                "Committed snapshot '{snapshot}' (volume '{volume}' integrity preserved)"
            )
            .map_err(|e| CliError::Io(e.to_string()))
        }
    } else {
        match send_rpc(
            &global.socket,
            &ControlRequest::DiscardBranch {
                branch_id: branch_id.clone(),
            },
        )? {
            ControlResult::DiscardBranch { .. } => {}
            other => {
                return Err(CliError::Io(format!(
                    "unexpected DiscardBranch response: {other:?}"
                )));
            }
        }

        if global.json {
            return write_json(
                out,
                &RunJsonOut {
                    outcome: "discarded",
                    volume,
                    branch_id,
                    snapshot: None,
                    tainted: None,
                    declassified: false,
                    exit_code,
                    output,
                    diff,
                },
            );
        }

        writeln!(
            out,
            "Discarded branch '{branch_id}' on volume '{volume}' (zero drift)"
        )
        .map_err(|e| CliError::Io(e.to_string()))
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_dir_for_import(
    dir: &Path,
    prefix: &str,
    depth: usize,
    matcher: &mut IgnoreMatcher,
    no_gitignore: bool,
    max_bytes: u64,
    max_entries: usize,
    entries: &mut usize,
    bytes: &mut u64,
    emit: &mut dyn FnMut(&ImportFrame) -> io::Result<()>,
) -> io::Result<()> {
    if depth > MAX_TREE_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("directory nesting exceeds limit ({MAX_TREE_DEPTH})"),
        ));
    }
    let saved_rules = if no_gitignore {
        None
    } else {
        Some(matcher.push_gitignore_file(dir, prefix))
    };

    let res = (|| -> io::Result<()> {
        let mut names: Vec<_> = fs::read_dir(dir)?
            .map(|e| Ok(e?.file_name()))
            .collect::<io::Result<_>>()?;
        names.sort();

        for name in names {
            let name_str = name.to_string_lossy();
            let rel = if prefix.is_empty() {
                name_str.into_owned()
            } else {
                format!("{prefix}/{name_str}")
            };
            let full = dir.join(&name);
            let meta = fs::symlink_metadata(&full)?;
            let ft = meta.file_type();
            let mode = meta.mode();
            let is_dir = ft.is_dir();

            if matcher.is_ignored(&rel, is_dir) {
                continue;
            }
            if *entries >= max_entries {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("import entry count exceeds limit ({max_entries})"),
                ));
            }
            if mode & 0o6000 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("refusing to import setuid/setgid entry {rel:?}"),
                ));
            }

            *entries += 1;
            if is_dir {
                emit(&ImportFrame::Dir {
                    path: rel.clone(),
                    mode: mode & 0o777,
                })?;
                stream_dir_for_import(
                    &full,
                    &rel,
                    depth + 1,
                    matcher,
                    no_gitignore,
                    max_bytes,
                    max_entries,
                    entries,
                    bytes,
                    emit,
                )?;
            } else if ft.is_file() {
                let mut file = open_regular_nofollow(&full)?;
                let size = file.metadata()?.len();
                if bytes
                    .checked_add(size)
                    .is_none_or(|total| total > max_bytes)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("import exceeds {max_bytes} byte limit"),
                    ));
                }
                emit(&ImportFrame::FileBegin {
                    path: rel.clone(),
                    mode: mode & 0o777,
                    size,
                })?;
                let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                let mut sent = 0u64;
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    sent += n as u64;
                    if sent > size {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("file {rel:?} grew during import"),
                        ));
                    }
                    emit(&ImportFrame::FileChunk {
                        data_hex: encode_hex(&buf[..n]),
                    })?;
                }
                if sent != size {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("file {rel:?} changed size during import ({sent} != {size})"),
                    ));
                }
                *bytes += sent;
                emit(&ImportFrame::FileEnd {})?;
            } else if ft.is_symlink() {
                let target = fs::read_link(&full)?;
                let target_str = target.to_str().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("non-UTF-8 symlink target at {rel:?}"),
                    )
                })?;
                if target.is_absolute() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("refusing to import absolute symlink {rel:?} -> {target_str:?}"),
                    ));
                }
                let mut cur_depth = depth as isize;
                for comp in target.components() {
                    match comp {
                        std::path::Component::ParentDir => {
                            cur_depth -= 1;
                            if cur_depth < 0 {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "refusing to import root-escaping symlink {rel:?} -> {target_str:?}"
                                    ),
                                ));
                            }
                        }
                        std::path::Component::Normal(_) => cur_depth += 1,
                        _ => {}
                    }
                }
                emit(&ImportFrame::Symlink {
                    path: rel,
                    target: target_str.to_string(),
                })?;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("refusing to import special file {rel:?} (mode=0o{mode:o})"),
                ));
            }
        }
        Ok(())
    })();

    if let Some(saved) = saved_rules {
        matcher.truncate(saved);
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn handle_volumes_import<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    volume: String,
    host_dir: PathBuf,
    excludes: Vec<String>,
    no_gitignore: bool,
    max_bytes: Option<u64>,
    max_entries: Option<usize>,
) -> Result<(), CliError> {
    let root_meta = fs::symlink_metadata(&host_dir)
        .map_err(|e| CliError::Io(format!("stat import dir {}: {e}", host_dir.display())))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(CliError::Usage(format!(
            "import source {} must be a real directory (symlinks rejected)",
            host_dir.display()
        )));
    }
    // Let the server enforce its configured TransferLimits ceiling instead of clamping client-side.
    let byte_cap = max_bytes.unwrap_or(u64::MAX);
    let entry_cap = max_entries.unwrap_or(usize::MAX);
    let mut matcher = IgnoreMatcher::from_excludes(&excludes);
    let mut entries = 0usize;
    let mut bytes = 0u64;

    let resp = call_unix_import(&global.socket, &volume, max_bytes, max_entries, |emit| {
        stream_dir_for_import(
            &host_dir,
            "",
            0,
            &mut matcher,
            no_gitignore,
            byte_cap,
            entry_cap,
            &mut entries,
            &mut bytes,
            emit,
        )
    })
    .map_err(|e| {
        if matches!(
            e.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
        ) {
            CliError::PolicyDenied(e.to_string())
        } else {
            CliError::Io(format!("stream import to {}: {e}", global.socket.display()))
        }
    })?;

    let (snapshot, sent_entries, sent_bytes) = match unwrap_response(resp)? {
        ControlResult::ImportVolume {
            snapshot,
            entries,
            bytes,
            ..
        } => (snapshot, entries, bytes),
        other => {
            return Err(CliError::Io(format!(
                "unexpected ImportVolume response: {other:?}"
            )));
        }
    };
    if global.json {
        #[derive(Serialize)]
        struct ImportOut {
            volume: String,
            snapshot: String,
            entries: usize,
            bytes: u64,
        }
        return write_json(
            out,
            &ImportOut {
                volume,
                snapshot,
                entries: sent_entries,
                bytes: sent_bytes,
            },
        );
    }
    writeln!(
        out,
        "Imported '{}' -> snapshot '{snapshot}' ({sent_entries} entries, {sent_bytes} B)",
        volume
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

struct ExportWriter {
    dest_root: PathBuf,
    created_root: bool,
    created_top_level: Vec<PathBuf>,
    entries: usize,
    bytes: u64,
    open_file: Option<(fs::File, u64, u64)>,
}

impl ExportWriter {
    fn prepare(dest_dir: &Path) -> Result<Self, CliError> {
        let created_root = match fs::symlink_metadata(dest_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CliError::Usage(format!(
                        "export destination {} must be a real directory (symlinks rejected)",
                        dest_dir.display()
                    )));
                }
                let mut it = fs::read_dir(dest_dir).map_err(|e| {
                    CliError::Io(format!("read export dir {}: {e}", dest_dir.display()))
                })?;
                if it.next().is_some() {
                    return Err(CliError::Usage(format!(
                        "export destination {} must be empty",
                        dest_dir.display()
                    )));
                }
                false
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(dest_dir).map_err(|e| {
                    CliError::Io(format!("create export dir {}: {e}", dest_dir.display()))
                })?;
                true
            }
            Err(e) => {
                return Err(CliError::Io(format!(
                    "stat export dir {}: {e}",
                    dest_dir.display()
                )));
            }
        };
        Ok(Self {
            dest_root: dest_dir.to_path_buf(),
            created_root,
            created_top_level: Vec::new(),
            entries: 0,
            bytes: 0,
            open_file: None,
        })
    }

    fn resolve_target(&self, rel: &str) -> io::Result<(Vec<String>, PathBuf)> {
        let parts = validate_rel_path_strict(rel)?;
        let mut cur = self.dest_root.clone();
        for seg in &parts[..parts.len() - 1] {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    let ft = meta.file_type();
                    if ft.is_symlink() || !ft.is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "refusing to traverse symlink/non-dir ancestor {}",
                                cur.display()
                            ),
                        ));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&cur)?;
                    fs::set_permissions(&cur, fs::Permissions::from_mode(0o755))?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok((parts.clone(), cur.join(&parts[parts.len() - 1])))
    }

    fn handle_frame(&mut self, frame: ControlResponse) -> io::Result<()> {
        match frame {
            ControlResponse::ExportDir { path, mode } => {
                if self.open_file.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export dir received inside open file",
                    ));
                }
                if mode & 0o6000 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("refusing setuid/setgid export dir {path:?}"),
                    ));
                }
                let (parts, dst) = self.resolve_target(&path)?;
                fs::create_dir(&dst)?;
                fs::set_permissions(&dst, fs::Permissions::from_mode((mode & 0o777) | 0o700))?;
                if parts.len() == 1 {
                    self.created_top_level.push(dst);
                }
                self.entries = self.entries.saturating_add(1);
                Ok(())
            }
            ControlResponse::ExportFileBegin { path, mode, size } => {
                if self.open_file.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export file begin received inside open file",
                    ));
                }
                if mode & 0o6000 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("refusing setuid/setgid export file {path:?}"),
                    ));
                }
                if self.bytes.checked_add(size).is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export byte counter overflow",
                    ));
                }
                let (parts, dst) = self.resolve_target(&path)?;
                let file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .custom_flags(O_NOFOLLOW)
                    .mode((mode & 0o777) | 0o200)
                    .open(&dst)?;
                if parts.len() == 1 {
                    self.created_top_level.push(dst);
                }
                self.entries += 1;
                self.open_file = Some((file, size, 0));
                Ok(())
            }
            ControlResponse::ExportFileChunk { data_hex } => {
                let bytes = decode_hex_vec(&data_hex)
                    .map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
                let Some((file, declared, written)) = self.open_file.as_mut() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export file chunk received without open file",
                    ));
                };
                let n = bytes.len() as u64;
                if written.checked_add(n).is_none_or(|w| w > *declared) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export file chunk exceeds declared size",
                    ));
                }
                file.write_all(&bytes)?;
                *written += n;
                self.bytes += n;
                Ok(())
            }
            ControlResponse::ExportFileEnd {} => {
                let Some((_file, declared, written)) = self.open_file.take() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export file end received without open file",
                    ));
                };
                if written != declared {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("export file truncated ({written} != {declared})"),
                    ));
                }
                Ok(())
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected export frame: {other:?}"),
            )),
        }
    }

    fn rollback(&mut self) {
        self.open_file.take();
        if self.created_root {
            let _ = fs::remove_dir_all(&self.dest_root);
        } else {
            for p in self.created_top_level.drain(..) {
                let _ = if p.is_dir() {
                    fs::remove_dir_all(&p)
                } else {
                    fs::remove_file(&p)
                };
            }
        }
    }
}

fn handle_volumes_export<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    volume: String,
    dest_dir: PathBuf,
    snapshot: Option<String>,
) -> Result<(), CliError> {
    let mut writer = ExportWriter::prepare(&dest_dir)?;
    let call_res = call_unix_export(&global.socket, &volume, snapshot.as_deref(), |frame| {
        writer.handle_frame(frame)
    });
    let resp = match call_res {
        Ok(r) => r,
        Err(e) => {
            writer.rollback();
            return Err(CliError::Io(format!(
                "stream export from {}: {e}",
                global.socket.display()
            )));
        }
    };
    if writer.open_file.is_some() {
        writer.rollback();
        return Err(CliError::Io("export ended with unterminated file".into()));
    }
    let (snap_id, entries, bytes) = match unwrap_response(resp) {
        Ok(ControlResult::ExportVolume {
            snapshot,
            entries,
            bytes,
            ..
        }) => (snapshot, entries, bytes),
        Ok(other) => {
            writer.rollback();
            return Err(CliError::Io(format!(
                "unexpected ExportVolume response: {other:?}"
            )));
        }
        Err(err) => {
            writer.rollback();
            return Err(err);
        }
    };
    if global.json {
        #[derive(Serialize)]
        struct ExportOut {
            volume: String,
            snapshot: String,
            dest_dir: String,
            entries: usize,
            bytes: u64,
        }
        return write_json(
            out,
            &ExportOut {
                volume,
                snapshot: snap_id,
                dest_dir: dest_dir.display().to_string(),
                entries,
                bytes,
            },
        );
    }
    writeln!(
        out,
        "Exported '{volume}' ({snap_id}) -> {} ({entries} entries, {bytes} B)",
        dest_dir.display()
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_diff<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    branch_id: String,
) -> Result<(), CliError> {
    let (volume, entries, patch, truncated) = match send_rpc(
        &global.socket,
        &ControlRequest::DiffBranchPatch {
            branch_id: branch_id.clone(),
        },
    )? {
        ControlResult::DiffBranchPatch {
            volume,
            entries,
            patch,
            truncated,
            ..
        } => (volume, entries, patch, truncated),
        other => {
            return Err(CliError::Io(format!(
                "unexpected DiffBranchPatch response: {other:?}"
            )));
        }
    };
    if global.json {
        #[derive(Serialize)]
        struct DiffOut {
            volume: String,
            branch_id: String,
            entries: Vec<DiffEntry>,
            patch: String,
            truncated: bool,
        }
        return write_json(
            out,
            &DiffOut {
                volume,
                branch_id,
                entries,
                patch,
                truncated,
            },
        );
    }
    if entries.is_empty() {
        return writeln!(out, "No changes.").map_err(|e| CliError::Io(e.to_string()));
    }
    if !patch.is_empty() {
        let clean = sanitize_for_terminal(&patch);
        out.write_all(clean.as_bytes())
            .map_err(|e| CliError::Io(e.to_string()))?;
        if !clean.ends_with('\n') {
            writeln!(out).map_err(|e| CliError::Io(e.to_string()))?;
        }
    }
    if truncated {
        writeln!(out, "(diff truncated)").map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

fn read_secret_bytes<R: BufRead>(
    stdin: &mut R,
    value_file: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut buf = Zeroizing::new(Vec::new());
    if let Some(path) = value_file {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(path)
            .map_err(|e| CliError::Io(format!("open secret value file {}: {e}", path.display())))?;
        if !f
            .metadata()
            .map_err(|e| CliError::Io(e.to_string()))?
            .file_type()
            .is_file()
        {
            return Err(CliError::Usage(format!(
                "secret value file {} must be a regular file",
                path.display()
            )));
        }
        f.take((MAX_SECRET_VALUE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::Io(format!("read secret value file: {e}")))?;
        if buf.len() > MAX_SECRET_VALUE_BYTES {
            return Err(CliError::Usage(format!(
                "secret value exceeds {MAX_SECRET_VALUE_BYTES} byte limit"
            )));
        }
    } else {
        stdin
            .take((MAX_SECRET_VALUE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::Io(format!("read secret value from stdin: {e}")))?;
        if buf.len() > MAX_SECRET_VALUE_BYTES {
            return Err(CliError::Usage(format!(
                "secret value exceeds {MAX_SECRET_VALUE_BYTES} byte limit"
            )));
        }
        if buf.ends_with(b"\r\n") {
            let new_len = buf.len() - 2;
            buf.truncate(new_len);
        } else if buf.ends_with(b"\n") {
            let new_len = buf.len() - 1;
            buf.truncate(new_len);
        }
    }
    Ok(buf)
}

fn handle_secret_list<W: Write>(global: &GlobalOpts, out: &mut W) -> Result<(), CliError> {
    let secrets = match send_rpc(&global.socket, &ControlRequest::SecretList {})? {
        ControlResult::SecretList { secrets } => secrets,
        other => {
            return Err(CliError::Io(format!(
                "unexpected SecretList response: {other:?}"
            )));
        }
    };
    if global.json {
        return write_json(out, &secrets);
    }
    if secrets.is_empty() {
        return writeln!(out, "No secrets stored.").map_err(|e| CliError::Io(e.to_string()));
    }
    for s in &secrets {
        writeln!(out, "{} consumer={}", s.id, s.consumer_id)
            .map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

fn handle_secret_set<R: BufRead, W: Write>(
    global: &GlobalOpts,
    stdin: &mut R,
    out: &mut W,
    id: String,
    consumer_id: String,
    value_file: Option<PathBuf>,
) -> Result<(), CliError> {
    let raw = read_secret_bytes(stdin, value_file.as_deref())?;
    let value_hex = Zeroizing::new(encode_hex(&raw));
    let secret: SecretSummary = match send_rpc(
        &global.socket,
        &ControlRequest::SecretSet {
            id,
            consumer_id,
            value_hex: value_hex.to_string(),
        },
    )? {
        ControlResult::SecretSet { secret } => secret,
        other => {
            return Err(CliError::Io(format!(
                "unexpected SecretSet response: {other:?}"
            )));
        }
    };
    if global.json {
        return write_json(out, &secret);
    }
    writeln!(
        out,
        "Stored secret '{}' for consumer '{}'",
        secret.id, secret.consumer_id
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_secret_rm<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    id: String,
) -> Result<(), CliError> {
    let removed = match send_rpc(
        &global.socket,
        &ControlRequest::SecretRemove { id: id.clone() },
    )? {
        ControlResult::SecretRemove { removed, .. } => removed,
        other => {
            return Err(CliError::Io(format!(
                "unexpected SecretRemove response: {other:?}"
            )));
        }
    };
    if global.json {
        #[derive(Serialize)]
        struct RmOut {
            id: String,
            removed: bool,
        }
        return write_json(out, &RmOut { id, removed });
    }
    if removed {
        writeln!(out, "Removed secret '{id}'").map_err(|e| CliError::Io(e.to_string()))
    } else {
        writeln!(out, "Secret '{id}' not found").map_err(|e| CliError::Io(e.to_string()))
    }
}

fn handle_discard<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    branch_id: String,
) -> Result<(), CliError> {
    match send_rpc(
        &global.socket,
        &ControlRequest::DiscardBranch {
            branch_id: branch_id.clone(),
        },
    )? {
        ControlResult::DiscardBranch { .. } => {}
        other => {
            return Err(CliError::Io(format!(
                "unexpected DiscardBranch response: {other:?}"
            )));
        }
    }

    if global.json {
        #[derive(Serialize)]
        struct DiscardOut {
            outcome: &'static str,
            branch_id: String,
        }
        return write_json(
            out,
            &DiscardOut {
                outcome: "discarded",
                branch_id,
            },
        );
    }

    writeln!(out, "Discarded branch '{branch_id}'").map_err(|e| CliError::Io(e.to_string()))
}

fn handle_image_pull<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    image_ref: String,
    alias: Option<String>,
) -> Result<(), CliError> {
    let alias = alias.unwrap_or_else(|| default_image_alias(&image_ref));
    let image = match send_rpc(
        &global.socket,
        &ControlRequest::ImagePull { alias, image_ref },
    )? {
        ControlResult::ImagePull { image } => image,
        other => {
            return Err(CliError::Io(format!(
                "unexpected ImagePull response: {other:?}"
            )));
        }
    };
    if global.json {
        return write_json(out, &image);
    }
    writeln!(
        out,
        "Pulled '{}' -> {} (snapshot={}, layers={}, reused={})",
        image.alias,
        image.image_ref,
        image.snapshot_id,
        image.layer_digests.len(),
        image.cached_layers_reused
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_image_ls<W: Write>(global: &GlobalOpts, out: &mut W) -> Result<(), CliError> {
    let images = match send_rpc(&global.socket, &ControlRequest::ImageList {})? {
        ControlResult::ImageList { images } => images,
        other => {
            return Err(CliError::Io(format!(
                "unexpected ImageList response: {other:?}"
            )));
        }
    };
    if global.json {
        return write_json(out, &images);
    }
    if images.is_empty() {
        return writeln!(out, "No cached OCI images.").map_err(|e| CliError::Io(e.to_string()));
    }
    for img in &images {
        writeln!(
            out,
            "{} ref={} snapshot={} layers={}",
            img.alias,
            img.image_ref,
            img.snapshot_id,
            img.layer_digests.len()
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

fn handle_rewind<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    volume: String,
    snapshot: String,
) -> Result<(), CliError> {
    let updated = match send_rpc(
        &global.socket,
        &ControlRequest::RewindVolume { volume, snapshot },
    )? {
        ControlResult::RewindVolume { volume } => volume,
        other => {
            return Err(CliError::Io(format!(
                "unexpected RewindVolume response: {other:?}"
            )));
        }
    };

    if global.json {
        #[derive(Serialize)]
        struct RewindOut {
            volume: Volume,
        }
        return write_json(out, &RewindOut { volume: updated });
    }

    writeln!(
        out,
        "Rewound volume '{}' HEAD to '{}'",
        updated.name, updated.head
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn handle_override_sign<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    spec_hash: String,
    egress: EgressClass,
    expires_in: u64,
    reason: String,
    principal: String,
    signing_key_file: PathBuf,
    out_path: Option<PathBuf>,
) -> Result<(), CliError> {
    if spec_hash.len() != 64
        || !spec_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CliError::Usage(
            "--spec-hash must be 64 lowercase hex characters".into(),
        ));
    }

    let sk = load_signing_key_file(&signing_key_file)?;
    let expires_at = current_epoch_s().saturating_add(expires_in);
    let grant = sign_override_grant(
        OverrideGrant {
            spec_hash,
            target_egress: egress,
            expires_at,
            reason,
            principal,
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
        &sk,
    );

    if let Some(dest) = out_path {
        let mut payload = serde_json::to_vec_pretty(&grant)
            .map_err(|e| CliError::Io(format!("serialize grant: {e}")))?;
        payload.push(b'\n');
        atomic_write_bytes(&dest, &payload)
            .map_err(|e| CliError::Io(format!("write override grant {}: {e}", dest.display())))?;

        if global.json {
            #[derive(Serialize)]
            struct SignOut {
                grant: OverrideGrant,
                out_path: String,
            }
            return write_json(
                out,
                &SignOut {
                    grant,
                    out_path: dest.display().to_string(),
                },
            );
        }

        return writeln!(
            out,
            "Signed override grant -> {} (signer={}, expires_at={})",
            dest.display(),
            grant.signer_pubkey_hex,
            grant.expires_at
        )
        .map_err(|e| CliError::Io(e.to_string()));
    }

    write_json(out, &grant)
}

fn handle_override_trust_key<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    pubkey_hex: Option<String>,
    signing_key_file: Option<PathBuf>,
) -> Result<(), CliError> {
    let pubkey_hex = match (pubkey_hex, signing_key_file) {
        (Some(hex), None) => hex,
        (None, Some(path)) => {
            let sk = load_signing_key_file(&path)?;
            let vk = SigningKey::from_bytes(&sk).verifying_key();
            encode_hex(&vk.to_bytes())
        }
        _ => {
            return Err(CliError::Usage(
                "override trust-key requires exactly one of --pubkey-hex or --signing-key-file"
                    .into(),
            ));
        }
    };

    let policy = match send_rpc(
        &global.socket,
        &ControlRequest::AddOverrideKey {
            pubkey_hex: pubkey_hex.clone(),
        },
    )? {
        ControlResult::HostPolicy { policy } => policy,
        other => {
            return Err(CliError::Io(format!(
                "unexpected AddOverrideKey response: {other:?}"
            )));
        }
    };

    if global.json {
        #[derive(Serialize)]
        struct TrustKeyOut {
            pubkey_hex: String,
            trusted_override_pubkeys_hex: Vec<String>,
        }
        return write_json(
            out,
            &TrustKeyOut {
                pubkey_hex,
                trusted_override_pubkeys_hex: policy.trusted_override_pubkeys_hex,
            },
        );
    }

    writeln!(
        out,
        "Trusted override verifying key {} (total trusted: {})",
        pubkey_hex,
        policy.trusted_override_pubkeys_hex.len()
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

/// Launch an interactive Planner Box session streaming `stdin_reader` directly to the guest PTY.
#[allow(clippy::too_many_arguments)]
pub fn run_agent_with_stdin<R: Read + Send + 'static, W1: Write, W2: Write>(
    global: &GlobalOpts,
    stdin_reader: R,
    stdout: &mut W1,
    stderr: &mut W2,
    volumes: Vec<String>,
    rootfs: String,
    egress: EgressClass,
    ttl_secs: Option<u64>,
    command: Vec<String>,
) -> Result<(), CliError> {
    let req = ControlRequest::StartAgentSession {
        volumes,
        rootfs,
        egress,
        command,
        ttl_secs,
    };
    let resp = call_unix_agent(&global.socket, &req, stdin_reader, |bytes| {
        if global.json {
            stderr.write_all(bytes)?;
            stderr.flush()
        } else {
            stdout.write_all(bytes)?;
            stdout.flush()
        }
    })
    .map_err(|e| CliError::Io(format!("connect {}: {e}", global.socket.display())))?;

    match unwrap_response(resp)? {
        ControlResult::AgentSession {
            session_id,
            exit_code,
            timed_out,
        } => {
            if global.json {
                #[derive(Serialize)]
                struct AgentOut {
                    session_id: String,
                    exit_code: i32,
                    timed_out: bool,
                }
                write_json(
                    stdout,
                    &AgentOut {
                        session_id: session_id.clone(),
                        exit_code,
                        timed_out,
                    },
                )?;
            } else {
                // Restore safe host terminal state (reset SGR, show cursor, leave alt-screen & bracketed paste).
                let _ = stdout.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l\x1b[?2004l");
                let _ = stdout.flush();
                if timed_out {
                    writeln!(stderr, "alembicctl: agent session {session_id} timed out")
                        .map_err(|e| CliError::Io(e.to_string()))?;
                }
            }
            if exit_code != 0 {
                return Err(CliError::AgentExited {
                    session_id,
                    exit_code,
                });
            }
            Ok(())
        }
        other => Err(CliError::Io(format!(
            "unexpected StartAgentSession response: {other:?}"
        ))),
    }
}

fn handle_commit<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    volume: String,
    branch_id: String,
    declassify: bool,
) -> Result<(), CliError> {
    match send_rpc(
        &global.socket,
        &ControlRequest::CommitBranch {
            volume: volume.clone(),
            branch_id: branch_id.clone(),
            declassify,
        },
    )? {
        ControlResult::CommitBranch {
            volume,
            branch_id,
            snapshot,
            tainted,
        } => {
            if global.json {
                #[derive(Serialize)]
                struct CommitOut {
                    volume: String,
                    branch_id: String,
                    snapshot: String,
                    tainted: bool,
                    declassified: bool,
                }
                return write_json(
                    out,
                    &CommitOut {
                        volume,
                        branch_id,
                        snapshot,
                        tainted,
                        declassified: declassify,
                    },
                );
            }
            writeln!(
                out,
                "Committed branch '{branch_id}' on '{volume}' -> snapshot '{snapshot}' (tainted={tainted})"
            )
            .map_err(|e| CliError::Io(e.to_string()))
        }
        other => Err(CliError::Io(format!(
            "unexpected CommitBranch response: {other:?}"
        ))),
    }
}

/// Parse and execute an `alembicctl` invocation using caller-provided I/O (delegating VM execution to `alembicd`).
pub fn execute<R: BufRead, W1: Write, W2: Write>(
    args: &[String],
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let parsed = parse_cli(args)?;
    match parsed.command {
        Command::Help => stdout
            .write_all(usage_text().as_bytes())
            .map_err(|e| CliError::Io(e.to_string())),
        Command::Status => handle_status(&parsed.global, stdout),
        Command::VolumesList => handle_volumes_list(&parsed.global, stdout),
        Command::VolumesInit {
            name,
            mode,
            sensitivity,
            integrity,
        } => handle_volumes_init(&parsed.global, stdout, name, mode, sensitivity, integrity),
        Command::VolumesImport {
            volume,
            host_dir,
            excludes,
            no_gitignore,
            max_bytes,
            max_entries,
        } => handle_volumes_import(
            &parsed.global,
            stdout,
            volume,
            host_dir,
            excludes,
            no_gitignore,
            max_bytes,
            max_entries,
        ),
        Command::VolumesExport {
            volume,
            dest_dir,
            snapshot,
        } => handle_volumes_export(&parsed.global, stdout, volume, dest_dir, snapshot),
        Command::Diff { branch_id } => handle_diff(&parsed.global, stdout, branch_id),
        Command::Commit {
            volume,
            branch_id,
            declassify,
        } => handle_commit(&parsed.global, stdout, volume, branch_id, declassify),
        Command::SecretList => handle_secret_list(&parsed.global, stdout),
        Command::SecretSet {
            id,
            consumer_id,
            value_file,
        } => handle_secret_set(&parsed.global, stdin, stdout, id, consumer_id, value_file),
        Command::SecretRemove { id } => handle_secret_rm(&parsed.global, stdout, id),
        Command::Label {
            volume,
            sensitivity,
            integrity,
        } => handle_label(&parsed.global, stdout, volume, sensitivity, integrity),
        Command::Run {
            volume,
            branch_id,
            workspace_id,
            egress,
            egress_allow,
            integrity,
            secrets,
            override_path,
            rootfs,
            timeout_secs,
            choice,
            declassify,
            command,
        } => handle_run(
            &parsed.global,
            stdin,
            stdout,
            stderr,
            volume,
            branch_id,
            workspace_id,
            egress,
            egress_allow,
            integrity,
            secrets,
            override_path,
            rootfs,
            timeout_secs,
            choice,
            declassify,
            command,
        ),
        Command::Rewind { volume, snapshot } => {
            handle_rewind(&parsed.global, stdout, volume, snapshot)
        }
        Command::Discard { branch_id } => handle_discard(&parsed.global, stdout, branch_id),
        Command::ImagePull { image_ref, alias } => {
            handle_image_pull(&parsed.global, stdout, image_ref, alias)
        }
        Command::ImageList => handle_image_ls(&parsed.global, stdout),
        Command::Agent {
            volumes,
            rootfs,
            egress,
            ttl_secs,
            command,
        } => {
            let mut input_buf = Vec::new();
            stdin
                .read_to_end(&mut input_buf)
                .map_err(|e| CliError::Io(e.to_string()))?;
            run_agent_with_stdin(
                &parsed.global,
                io::Cursor::new(input_buf),
                stdout,
                stderr,
                volumes,
                rootfs,
                egress,
                ttl_secs,
                command,
            )
        }
        Command::OverrideSign {
            spec_hash,
            egress,
            expires_in,
            reason,
            principal,
            signing_key_file,
            out_path,
        } => handle_override_sign(
            &parsed.global,
            stdout,
            spec_hash,
            egress,
            expires_in,
            reason,
            principal,
            signing_key_file,
            out_path,
        ),
        Command::OverrideTrustKey {
            pubkey_hex,
            signing_key_file,
        } => handle_override_trust_key(&parsed.global, stdout, pubkey_hex, signing_key_file),
    }
}
