//! CLI argument types, usage text, and parsers for `alembicctl`.

#![forbid(unsafe_code)]

use std::env;
use std::fmt;
use std::path::PathBuf;

use alembic_control_api::{DEFAULT_CONTROL_SOCKET, EgressTarget, ErrorCode};
use alembic_gatekeeper::{EgressClass, Integrity, Sensitivity, validate_id};
use state_btrfs::VolumeMode;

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
pub struct ImportOpts {
    pub volume: String,
    pub host_dir: PathBuf,
    pub excludes: Vec<String>,
    pub no_gitignore: bool,
    pub max_bytes: Option<u64>,
    pub max_entries: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOpts {
    pub volume: String,
    pub branch_id: Option<String>,
    pub workspace_id: Option<String>,
    pub egress: EgressClass,
    pub egress_allow: Vec<EgressTarget>,
    pub integrity: Integrity,
    pub secrets: Vec<String>,
    pub override_path: Option<PathBuf>,
    pub rootfs: Option<String>,
    pub timeout_secs: Option<u64>,
    pub choice: PromptChoice,
    pub declassify: bool,
    pub command: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOpts {
    pub volumes: Vec<String>,
    pub rootfs: String,
    pub egress: EgressClass,
    pub ttl_secs: Option<u64>,
    pub command: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideSignOpts {
    pub spec_hash: String,
    pub egress: EgressClass,
    pub expires_in: u64,
    pub reason: String,
    pub principal: String,
    pub signing_key_file: PathBuf,
    pub out_path: Option<PathBuf>,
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
    VolumesImport(ImportOpts),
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
    Run(RunOpts),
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
    ImageRemove {
        alias: String,
    },
    Agent(AgentOpts),
    OverrideSign(OverrideSignOpts),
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
       image rm <alias>\n\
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
        return Ok(Command::VolumesImport(ImportOpts {
            volume: positionals[0].clone(),
            host_dir: PathBuf::from(&positionals[1]),
            excludes,
            no_gitignore,
            max_bytes,
            max_entries,
        }));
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

    Ok(Command::Run(RunOpts {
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
    }))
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
            "image requires subcommand: 'pull', 'ls', or 'rm'".into(),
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
        "rm" | "remove" => {
            if args.len() != 2 {
                return Err(CliError::Usage("image rm requires <alias>".into()));
            }
            let alias = args[1].clone();
            validate_id(&alias)
                .map_err(|e| CliError::Usage(format!("invalid image alias {alias:?}: {e}")))?;
            Ok(Command::ImageRemove { alias })
        }
        other => Err(CliError::Usage(format!(
            "unknown image subcommand '{other}' (expected 'pull', 'ls', or 'rm')"
        ))),
    }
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
    Ok(Command::Agent(AgentOpts {
        volumes,
        rootfs,
        egress,
        ttl_secs,
        command,
    }))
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
            Ok(Command::OverrideSign(OverrideSignOpts {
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
            }))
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
