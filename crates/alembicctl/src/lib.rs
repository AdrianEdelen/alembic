//! Minimal, GUI-wrappable workstation CLI library for the Alembic Control API.

#![forbid(unsafe_code)]

use std::env;
use std::fmt;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alembic_ab_boot::{BootState, Slot, sha256_file};
use alembic_control_api::{ControlRequest, ControlResponse, ControlResult, ErrorCode, call_unix};
use alembic_gatekeeper::{
    EgressClass, HostPolicy, Integrity, MountIntent, MountSpec, OverrideGrant, Sensitivity,
    WorkspaceReq, decode_hex_array, sign_override_grant,
};
use alembic_vmm::{BoxConfig, ResourceLimits, StateMount, run_ephemeral};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use state_btrfs::{Branch, BranchIntent, DiffEntry, Lease, Snapshot, Volume, VolumeMode};

/// Default operator Control API Unix domain socket path.
pub const DEFAULT_CONTROL_SOCKET: &str = "/run/alembic/control.sock";

static BRANCH_SEQ: AtomicU64 = AtomicU64::new(0);
static RUNTIME_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Io(String),
    Rpc { code: ErrorCode, message: String },
    PolicyDenied(String),
    Runner(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "{msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Rpc { code, message } => write!(f, "control API error ({code:?}): {message}"),
            Self::PolicyDenied(msg) => write!(f, "policy denied: {msg}"),
            Self::Runner(msg) => write!(f, "workload runner failed: {msg}"),
        }
    }
}

impl std::error::Error for CliError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutcome {
    pub exit_code: i32,
    pub output: String,
}

/// Pluggable workload execution backend for `alembicctl run`.
pub trait BranchRunner {
    fn run_branch(
        &self,
        branch_path: &Path,
        rootfs_override: Option<&Path>,
        command: &[String],
    ) -> Result<RunOutcome, String>;

    /// Executes a workload on `branch_path` with the requested `egress` policy.
    /// Backends that do not wire an egress proxy MUST override this to fail closed.
    fn run_on_branch(
        &self,
        branch_path: &Path,
        rootfs_override: Option<&Path>,
        _egress: &EgressClass,
        command: &[String],
    ) -> Result<RunOutcome, String> {
        self.run_branch(branch_path, rootfs_override, command)
    }
}

/// Default zero-NIC KVM microVM runner backed by `alembic-vmm`.
#[derive(Debug, Clone)]
pub struct VmmBranchRunner {
    pub kernel: PathBuf,
    pub initramfs: Option<PathBuf>,
    pub default_rootfs: PathBuf,
    pub cloud_hypervisor_bin: PathBuf,
    pub virtiofsd_bin: PathBuf,
    pub timeout: Duration,
}

impl VmmBranchRunner {
    pub fn from_env() -> Self {
        let env_path = |key: &str, default: &str| {
            env::var_os(key)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(default))
        };
        let initramfs = env::var_os("ALEMBIC_INITRAMFS")
            .map(PathBuf::from)
            .or_else(|| {
                let p = PathBuf::from("/opt/alembic/guest-initramfs.cpio.gz");
                p.exists().then_some(p)
            });
        let timeout_secs = env::var("ALEMBIC_RUN_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&s| s > 0)
            .unwrap_or(60);
        Self {
            kernel: env_path("ALEMBIC_KERNEL", "/opt/alembic/bzImage"),
            initramfs,
            default_rootfs: env_path(
                "ALEMBIC_FFI_WORKSPACE",
                "/opt/alembic/ffi-workspace-busybox",
            ),
            cloud_hypervisor_bin: env_path("ALEMBIC_CLOUD_HYPERVISOR", "cloud-hypervisor"),
            virtiofsd_bin: env_path("ALEMBIC_VIRTIOFSD", "virtiofsd"),
            timeout: Duration::from_secs(timeout_secs),
        }
    }
}

struct TempRuntimeDir(PathBuf);

impl Drop for TempRuntimeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl BranchRunner for VmmBranchRunner {
    fn run_on_branch(
        &self,
        branch_path: &Path,
        rootfs_override: Option<&Path>,
        egress: &EgressClass,
        command: &[String],
    ) -> Result<RunOutcome, String> {
        if *egress != EgressClass::None {
            return Err(format!(
                "VmmBranchRunner does not wire egress_vsock; refusing non-none egress {egress:?} (fail closed)"
            ));
        }
        self.run_branch(branch_path, rootfs_override, command)
    }

    fn run_branch(
        &self,
        branch_path: &Path,
        rootfs_override: Option<&Path>,
        command: &[String],
    ) -> Result<RunOutcome, String> {
        let seq = RUNTIME_SEQ.fetch_add(1, Ordering::Relaxed);
        let run_dir = env::temp_dir().join(format!("alembicctl-vm-{}-{seq}", std::process::id()));
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&run_dir)
            .map_err(|e| format!("create runtime dir {}: {e}", run_dir.display()))?;
        fs::set_permissions(&run_dir, Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod runtime dir {}: {e}", run_dir.display()))?;
        let _cleanup = TempRuntimeDir(run_dir.clone());

        let mut limits = ResourceLimits::default_for_box(256);
        limits.strict = env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1");

        let cfg = BoxConfig {
            kernel: self.kernel.clone(),
            initramfs: self.initramfs.clone(),
            rootfs_dir: rootfs_override
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.default_rootfs.clone()),
            state: Some(StateMount {
                host_dir: branch_path.to_path_buf(),
                read_only: false,
            }),
            secrets_dir: None,
            vsock: None,
            egress_vsock: None,
            memory_mib: 256,
            cpus: 1,
            limits: Some(limits),
            runtime_dir: run_dir,
            command_override: command.to_vec(),
            cloud_hypervisor_bin: self.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.virtiofsd_bin.clone(),
        };

        let res = run_ephemeral(&cfg, self.timeout).map_err(|e| e.to_string())?;
        Ok(RunOutcome {
            exit_code: res.exit_code,
            output: res.serial_log,
        })
    }
}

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
    Label {
        volume: String,
        sensitivity: Sensitivity,
        integrity: Integrity,
    },
    Run {
        volume: String,
        branch_id: Option<String>,
        egress: EgressClass,
        integrity: Integrity,
        override_path: Option<PathBuf>,
        rootfs: Option<PathBuf>,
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
    UpdateStage {
        generation: String,
        version: u64,
        security_version: u64,
        signature_hex: String,
        artifact: PathBuf,
    },
    UpdateConfirm {
        slot: Slot,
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
       label <volume> --sensitivity sensitive|public --integrity trusted|untrusted\n\
       run --volume <vol> [--branch <id>] [--egress none|restricted:<policy>|unrestricted]\n\
           [--integrity untrusted|trusted] [--override <grant.json>] [--rootfs <dir>]\n\
           [--yes|--no] [--declassify] -- <cmd...>\n\
       rewind <volume> <snapshot>\n\
       discard <branch-id>\n\
       update stage --generation <id> --version <v> --security-version <sv> --signature-hex <hex> --artifact <path>\n\
       update confirm --slot a|b\n\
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
        "rewind" => parse_rewind_cmd(&rest[1..])?,
        "discard" => parse_discard_cmd(&rest[1..])?,
        "update" => parse_update_cmd(&rest[1..])?,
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
    if args[0] != "init" {
        return Err(CliError::Usage(format!(
            "unknown volumes subcommand '{}' (expected 'init' or no args to list)",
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
    let mut egress = EgressClass::None;
    let mut integrity = Integrity::Untrusted;
    let mut override_path: Option<PathBuf> = None;
    let mut rootfs: Option<PathBuf> = None;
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
        } else if a == "--egress" || a.starts_with("--egress=") {
            egress = parse_egress(&take_opt_value(args, &mut i, "--egress")?)?;
        } else if a == "--integrity" || a.starts_with("--integrity=") {
            integrity = parse_integrity(&take_opt_value(args, &mut i, "--integrity")?)?;
        } else if a == "--override" || a.starts_with("--override=") {
            override_path = Some(PathBuf::from(take_opt_value(args, &mut i, "--override")?));
        } else if a == "--rootfs" || a.starts_with("--rootfs=") {
            rootfs = Some(PathBuf::from(take_opt_value(args, &mut i, "--rootfs")?));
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
        egress,
        integrity,
        override_path,
        rootfs,
        choice,
        declassify,
        command,
    })
}

fn parse_rewind_cmd(args: &[String]) -> Result<Command, CliError> {
    if args.len() != 2 {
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

fn parse_update_cmd(args: &[String]) -> Result<Command, CliError> {
    if args.is_empty() {
        return Err(CliError::Usage(
            "update requires subcommand: 'stage' or 'confirm'".into(),
        ));
    }
    match args[0].as_str() {
        "stage" => {
            let mut generation: Option<String> = None;
            let mut version: Option<u64> = None;
            let mut security_version: Option<u64> = None;
            let mut signature_hex: Option<String> = None;
            let mut artifact: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--generation" || a.starts_with("--generation=") {
                    generation = Some(take_opt_value(args, &mut i, "--generation")?);
                } else if a == "--version" || a.starts_with("--version=") {
                    let raw = take_opt_value(args, &mut i, "--version")?;
                    version =
                        Some(raw.parse::<u64>().map_err(|e| {
                            CliError::Usage(format!("invalid --version '{raw}': {e}"))
                        })?);
                } else if a == "--security-version" || a.starts_with("--security-version=") {
                    let raw = take_opt_value(args, &mut i, "--security-version")?;
                    security_version = Some(raw.parse::<u64>().map_err(|e| {
                        CliError::Usage(format!("invalid --security-version '{raw}': {e}"))
                    })?);
                } else if a == "--signature-hex" || a.starts_with("--signature-hex=") {
                    signature_hex = Some(take_opt_value(args, &mut i, "--signature-hex")?);
                } else if a == "--artifact" || a.starts_with("--artifact=") {
                    artifact = Some(PathBuf::from(take_opt_value(args, &mut i, "--artifact")?));
                } else {
                    return Err(CliError::Usage(format!(
                        "unknown flag for update stage: {a}"
                    )));
                }
            }
            Ok(Command::UpdateStage {
                generation: generation.ok_or_else(|| {
                    CliError::Usage("update stage requires --generation <id>".into())
                })?,
                version: version
                    .ok_or_else(|| CliError::Usage("update stage requires --version <v>".into()))?,
                security_version: security_version.ok_or_else(|| {
                    CliError::Usage("update stage requires --security-version <sv>".into())
                })?,
                signature_hex: signature_hex.ok_or_else(|| {
                    CliError::Usage("update stage requires --signature-hex <hex>".into())
                })?,
                artifact: artifact.ok_or_else(|| {
                    CliError::Usage("update stage requires --artifact <path>".into())
                })?,
            })
        }
        "confirm" => {
            let mut slot: Option<Slot> = None;
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--slot" || a.starts_with("--slot=") {
                    let raw = take_opt_value(args, &mut i, "--slot")?;
                    slot =
                        Some(Slot::from_str(&raw).map_err(|e| {
                            CliError::Usage(format!("invalid --slot '{raw}': {e}"))
                        })?);
                } else {
                    return Err(CliError::Usage(format!(
                        "unknown flag for update confirm: {a}"
                    )));
                }
            }
            Ok(Command::UpdateConfirm {
                slot: slot
                    .ok_or_else(|| CliError::Usage("update confirm requires --slot a|b".into()))?,
            })
        }
        other => Err(CliError::Usage(format!(
            "unknown update subcommand '{other}' (expected 'stage' or 'confirm')"
        ))),
    }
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

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Load a 32-byte Ed25519 signing seed from either a raw 32-byte file or a 64-char hex text file.
pub fn load_signing_key_file(path: &Path) -> Result<[u8; 32], CliError> {
    let bytes = fs::read(path)
        .map_err(|e| CliError::Io(format!("read signing key {}: {e}", path.display())))?;
    if bytes.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        return Ok(seed);
    }
    if let Ok(text) = std::str::from_utf8(&bytes)
        && let Some(seed) = decode_hex_array::<32>(text.trim())
    {
        return Ok(seed);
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

fn send_rpc(socket: &Path, req: &ControlRequest) -> Result<ControlResult, CliError> {
    let resp = call_unix(socket, req).map_err(|e| {
        CliError::Io(format!(
            "connect/call control socket {}: {e}",
            socket.display()
        ))
    })?;
    match resp {
        ControlResponse::Ok { result } => Ok(result),
        ControlResponse::Error { code, message } => Err(CliError::Rpc { code, message }),
    }
}

struct StatusSnapshot {
    volumes: Vec<Volume>,
    snapshots: Vec<Snapshot>,
    branches: Vec<Branch>,
    boot: Option<BootState>,
    policy: Option<HostPolicy>,
}

fn fetch_status_and_policy(socket: &Path) -> Result<StatusSnapshot, CliError> {
    let (volumes, snapshots, branches, boot) = match send_rpc(socket, &ControlRequest::Status {})? {
        ControlResult::Status {
            volumes,
            snapshots,
            branches,
            boot,
        } => (volumes, snapshots, branches, boot.map(|b| *b)),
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
        boot,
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
    boot: Option<BootState>,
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
        boot: snap.boot,
        volumes: vol_views,
        branches: snap.branches,
        trusted_override_pubkeys_hex,
        allowed_restricted_tainted_policies,
    };

    if global.json {
        return write_json(out, &view);
    }

    match &view.boot {
        Some(b) => {
            let active_gen = b
                .slot_gen(b.active_slot)
                .map(|g| format!("{} (v{}, sv={})", g.id, g.version, g.security_version))
                .unwrap_or_else(|| "<missing>".to_string());
            writeln!(
                out,
                "Boot: slot={} gen={} min_sv={}",
                b.active_slot, active_gen, b.min_security_version
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
            if let Some(pending) = b.pending_slot {
                let pgen = b
                    .slot_gen(pending)
                    .map(|g| format!("{} (v{}, sv={})", g.id, g.version, g.security_version))
                    .unwrap_or_else(|| "<missing>".to_string());
                writeln!(
                    out,
                    "  pending: slot={pending} gen={pgen} tries={}",
                    b.remaining_tries
                )
                .map_err(|e| CliError::Io(e.to_string()))?;
            }
            if let Some(failed) = b.last_rollback_from {
                writeln!(out, "  last_rollback_from: slot={failed}")
                    .map_err(|e| CliError::Io(e.to_string()))?;
            }
        }
        None => {
            writeln!(out, "Boot: uninitialized").map_err(|e| CliError::Io(e.to_string()))?;
        }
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
    runner: &dyn BranchRunner,
    stdin: &mut R,
    out: &mut W1,
    err_out: &mut W2,
    volume: String,
    branch_id: Option<String>,
    egress: EgressClass,
    integrity: Integrity,
    override_path: Option<PathBuf>,
    rootfs: Option<PathBuf>,
    choice: PromptChoice,
    declassify: bool,
    command: Vec<String>,
) -> Result<(), CliError> {
    let branch_id = branch_id.unwrap_or_else(generate_branch_id);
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

    let ws_id = {
        let candidate = format!("ws-{branch_id}");
        if candidate.len() <= 64 {
            candidate
        } else {
            candidate[..64].to_string()
        }
    };

    let workspace = WorkspaceReq {
        id: ws_id,
        integrity,
        egress: egress.clone(),
        mounts: vec![MountSpec {
            volume_id: volume.clone(),
            intent: MountIntent::BranchCommit,
            branch_id: Some(branch_id.clone()),
        }],
        secrets: vec![],
    };

    let branch_path = match send_rpc(
        &global.socket,
        &ControlRequest::BranchVolume {
            volume: volume.clone(),
            branch_id: branch_id.clone(),
            intent: BranchIntent::Commit,
            workspace: workspace.clone(),
            override_grant: override_grant.clone(),
        },
    ) {
        Ok(ControlResult::BranchVolume { path, .. }) => PathBuf::from(path),
        Ok(other) => {
            return Err(CliError::Io(format!(
                "unexpected BranchVolume response: {other:?}"
            )));
        }
        Err(CliError::Rpc {
            code: ErrorCode::PolicyDenied,
            message,
        }) => {
            // Query CheckWorkspace to obtain authoritative spec_hash & structured reasons
            // so the operator can sign a scoped Ed25519 override if genuinely intended.
            let (spec_hash, reasons) = match send_rpc(
                &global.socket,
                &ControlRequest::CheckWorkspace {
                    workspace,
                    override_grant,
                },
            ) {
                Ok(ControlResult::CheckWorkspace {
                    spec_hash, reasons, ..
                }) => (Some(spec_hash), reasons),
                _ => (None, vec![message.clone()]),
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

    // Attach live process ID to prevent concurrent commit/discard while the workload runs.
    if let Err(err) = send_rpc(
        &global.socket,
        &ControlRequest::AttachBranch {
            branch_id: branch_id.clone(),
            pid: std::process::id(),
        },
    ) {
        let _ = send_rpc(
            &global.socket,
            &ControlRequest::DiscardBranch {
                branch_id: branch_id.clone(),
            },
        );
        return Err(err);
    }

    // Execute workload against the admitted CoW branch; always detach before diff/commit/discard.
    let run_result = runner.run_on_branch(&branch_path, rootfs.as_deref(), &egress, &command);
    let detach_res = send_rpc(
        &global.socket,
        &ControlRequest::DetachBranch {
            branch_id: branch_id.clone(),
        },
    );
    let run_outcome = match run_result {
        Ok(res) => {
            detach_res?;
            res
        }
        Err(err) => {
            let _ = send_rpc(
                &global.socket,
                &ControlRequest::DiscardBranch {
                    branch_id: branch_id.clone(),
                },
            );
            return Err(CliError::Runner(err));
        }
    };

    // Outside-in diff via host Control API.
    let diff = match send_rpc(
        &global.socket,
        &ControlRequest::DiffBranch {
            volume: volume.clone(),
            branch_id: branch_id.clone(),
        },
    ) {
        Ok(ControlResult::DiffBranch { entries, .. }) => entries,
        Ok(other) => {
            let _ = send_rpc(
                &global.socket,
                &ControlRequest::DiscardBranch {
                    branch_id: branch_id.clone(),
                },
            );
            return Err(CliError::Io(format!(
                "unexpected DiffBranch response: {other:?}"
            )));
        }
        Err(e) => {
            let _ = send_rpc(
                &global.socket,
                &ControlRequest::DiscardBranch {
                    branch_id: branch_id.clone(),
                },
            );
            return Err(e);
        }
    };

    if !global.json {
        if !run_outcome.output.is_empty() {
            write!(out, "{}", run_outcome.output).map_err(|e| CliError::Io(e.to_string()))?;
            if !run_outcome.output.ends_with('\n') {
                writeln!(out).map_err(|e| CliError::Io(e.to_string()))?;
            }
        }
        writeln!(
            out,
            "Workload exited with status {} on branch '{branch_id}' (volume '{volume}')",
            run_outcome.exit_code
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
        writeln!(out, "Outside-in diff ({} entries):", diff.len())
            .map_err(|e| CliError::Io(e.to_string()))?;
        for entry in &diff {
            writeln!(out, "  {entry}").map_err(|e| CliError::Io(e.to_string()))?;
        }
    }

    let keep = match choice {
        PromptChoice::Yes => true,
        PromptChoice::No => false,
        PromptChoice::Ask => {
            if global.json {
                write!(err_out, "Keep changes to '{volume}'? [Keep/Discard]: ")
                    .map_err(|e| CliError::Io(e.to_string()))?;
                err_out.flush().map_err(|e| CliError::Io(e.to_string()))?;
            } else {
                write!(out, "Keep changes to '{volume}'? [Keep/Discard]: ")
                    .map_err(|e| CliError::Io(e.to_string()))?;
                out.flush().map_err(|e| CliError::Io(e.to_string()))?;
            }
            let mut line = String::new();
            let n = stdin
                .read_line(&mut line)
                .map_err(|e| CliError::Io(format!("read prompt response: {e}")))?;
            if n == 0 {
                false
            } else {
                matches!(
                    line.trim().to_ascii_lowercase().as_str(),
                    "k" | "keep" | "y" | "yes"
                )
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
                declassify,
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
            Err(CliError::Rpc { code, message }) => {
                return Err(CliError::Rpc {
                    code,
                    message: format!(
                        "{message} (branch '{branch_id}' may still exist; inspect with `alembicctl status` or discard with `alembicctl discard {branch_id}`)"
                    ),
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
                    declassified: declassify && !tainted,
                    exit_code: run_outcome.exit_code,
                    output: run_outcome.output,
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
        } else if declassify {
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
                    exit_code: run_outcome.exit_code,
                    output: run_outcome.output,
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

fn handle_update_stage<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    generation: String,
    version: u64,
    security_version: u64,
    signature_hex: String,
    artifact: PathBuf,
) -> Result<(), CliError> {
    // Resolve relative paths against cwd without following leaf symlinks so the server
    // still rejects symlink artifacts cleanly.
    let artifact_path = if artifact.is_absolute() {
        artifact
    } else {
        env::current_dir()
            .map_err(|e| CliError::Io(format!("get current dir: {e}")))?
            .join(artifact)
    };
    let artifact_sha256 = sha256_file(&artifact_path)
        .map_err(|e| CliError::Io(format!("hash artifact {}: {e}", artifact_path.display())))?;

    let boot = match send_rpc(
        &global.socket,
        &ControlRequest::StageUpgrade {
            generation,
            version,
            artifact_sha256,
            security_version,
            signature_hex,
            artifact_path: artifact_path.display().to_string(),
        },
    )? {
        ControlResult::StageUpgrade { boot } => *boot,
        other => {
            return Err(CliError::Io(format!(
                "unexpected StageUpgrade response: {other:?}"
            )));
        }
    };

    if global.json {
        #[derive(Serialize)]
        struct StageOut {
            boot: BootState,
        }
        return write_json(out, &StageOut { boot });
    }

    let pending_slot = boot.pending_slot.map(|s| s.as_str()).unwrap_or("none");
    let staged_id = boot
        .pending_slot
        .and_then(|s| boot.slot_gen(s))
        .map(|g| g.id.as_str())
        .unwrap_or("unknown");
    writeln!(
        out,
        "Staged generation '{staged_id}' into slot {pending_slot} (active={}, tries={})",
        boot.active_slot, boot.remaining_tries
    )
    .map_err(|e| CliError::Io(e.to_string()))
}

fn handle_update_confirm<W: Write>(
    global: &GlobalOpts,
    out: &mut W,
    slot: Slot,
) -> Result<(), CliError> {
    let boot = match send_rpc(&global.socket, &ControlRequest::ConfirmBoot { slot })? {
        ControlResult::ConfirmBoot { boot } => *boot,
        other => {
            return Err(CliError::Io(format!(
                "unexpected ConfirmBoot response: {other:?}"
            )));
        }
    };

    if global.json {
        #[derive(Serialize)]
        struct ConfirmOut {
            boot: BootState,
        }
        return write_json(out, &ConfirmOut { boot });
    }

    writeln!(
        out,
        "Confirmed boot slot {} (min_security_version={})",
        boot.active_slot, boot.min_security_version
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
        let mut payload = serde_json::to_string_pretty(&grant)
            .map_err(|e| CliError::Io(format!("serialize grant: {e}")))?;
        payload.push('\n');
        fs::write(&dest, payload.as_bytes())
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

/// Parse and execute a `alembicctl` invocation using caller-provided I/O and `BranchRunner`.
pub fn execute<R: BufRead, W1: Write, W2: Write>(
    args: &[String],
    runner: &dyn BranchRunner,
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
        Command::Label {
            volume,
            sensitivity,
            integrity,
        } => handle_label(&parsed.global, stdout, volume, sensitivity, integrity),
        Command::Run {
            volume,
            branch_id,
            egress,
            integrity,
            override_path,
            rootfs,
            choice,
            declassify,
            command,
        } => handle_run(
            &parsed.global,
            runner,
            stdin,
            stdout,
            stderr,
            volume,
            branch_id,
            egress,
            integrity,
            override_path,
            rootfs,
            choice,
            declassify,
            command,
        ),
        Command::Rewind { volume, snapshot } => {
            handle_rewind(&parsed.global, stdout, volume, snapshot)
        }
        Command::Discard { branch_id } => handle_discard(&parsed.global, stdout, branch_id),
        Command::UpdateStage {
            generation,
            version,
            security_version,
            signature_hex,
            artifact,
        } => handle_update_stage(
            &parsed.global,
            stdout,
            generation,
            version,
            security_version,
            signature_hex,
            artifact,
        ),
        Command::UpdateConfirm { slot } => handle_update_confirm(&parsed.global, stdout, slot),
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
