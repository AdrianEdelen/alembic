//! Typed Layer 3 Control API wire protocol, constants, and backend trait interfaces.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use std::os::unix::net::UnixListener;

use alembic_gatekeeper::{
    EgressClass, HostPolicy, Integrity, OverrideGrant, PipeSpec, SecretSpec, Sensitivity,
    ServiceSpec, WorkspaceReq,
};
use serde::{Deserialize, Serialize};
use state_btrfs::{Branch, BranchIntent, DiffEntry, Snapshot, Volume, VolumeMode};

/// Default operator Control API Unix domain socket path.
pub const DEFAULT_CONTROL_SOCKET: &str = "/run/alembic/control.sock";
/// Default planner Control API Unix domain socket path.
pub const DEFAULT_PLANNER_SOCKET: &str = "/run/alembic/planner.sock";
/// Hard cap on a single newline-delimited JSON-RPC request frame (256 KiB; accommodates 64 KiB hex secrets).
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;
/// Hard cap on a single response frame read by `call_unix` (4 MiB).
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum raw plaintext secret size accepted over Control API (matches `secret-broker`).
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
pub const DEFAULT_RUN_TIMEOUT_SECS: u64 = 60;
pub const MAX_RUN_TIMEOUT_SECS: u64 = 570;
pub const DEFAULT_AGENT_TTL_SECS: u64 = 1800;
pub const MAX_AGENT_TTL_SECS: u64 = 7200;
pub const IMAGE_PULL_TIMEOUT_SECS: u64 = 300;
pub const CLIENT_TIMEOUT_SLACK_SECS: u64 = 30;
pub const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(5);
pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(10);
pub const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
pub const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_CONCURRENT_CLIENTS: usize = 32;
pub(crate) const PLANNER_MAX_ACTIVE_BRANCHES: usize = 4;
pub(crate) const PLANNER_RATE_LIMIT_MAX_REQS: usize = 60;
pub(crate) const PLANNER_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

/// Typed error returned by pluggable daemon backends so `ControlServer` maps error codes
/// without brittle substring matching on untyped strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    PolicyDenied(String),
    Invalid(String),
    Internal(String),
}

impl BackendError {
    pub fn into_error_parts(self) -> (ErrorCode, String) {
        match self {
            Self::PolicyDenied(msg) => (ErrorCode::PolicyDenied, msg),
            Self::Invalid(msg) => (ErrorCode::InvalidJson, msg),
            Self::Internal(msg) => (ErrorCode::Internal, msg),
        }
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyDenied(msg) | Self::Invalid(msg) | Self::Internal(msg) => {
                write!(f, "{msg}")
            }
        }
    }
}

impl std::error::Error for BackendError {}

/// RAII guard unlinking a bound Unix socket path on drop.
pub struct BoundSocketGuard {
    path: PathBuf,
}

impl BoundSocketGuard {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BoundSocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Inline allowlisted egress target passed by an operator on `RunWorkspace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressTarget {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub allow_connect: bool,
}

/// Server-side execution request dispatched to a plugged-in `WorkspaceExecutor`.
#[derive(Debug, Clone)]
pub struct WorkspaceExecRequest {
    pub volume: String,
    pub branch_id: String,
    pub branch_path: PathBuf,
    pub workspace: WorkspaceReq,
    pub rootfs: Option<String>,
    pub egress_allow: Vec<EgressTarget>,
    pub command: Vec<String>,
    pub timeout: Duration,
    pub planner_unbound: bool,
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

/// Outcome returned by a server-side `WorkspaceExecutor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceExecOutcome {
    pub exit_code: i32,
    pub output: String,
}

/// Pluggable server-side VM/sandbox runner invoked without holding `ControlServer`'s state lock.
pub trait WorkspaceExecutor: Send + Sync {
    fn execute(&self, req: &WorkspaceExecRequest) -> Result<WorkspaceExecOutcome, BackendError>;

    /// Variant that notifies `on_vmm_pid` once the child microVM PID is known.
    fn execute_with_pid_hook(
        &self,
        req: &WorkspaceExecRequest,
        _on_vmm_pid: &dyn Fn(u32),
    ) -> Result<WorkspaceExecOutcome, BackendError> {
        self.execute(req)
    }

    /// Variant that incrementally forwards guest output chunks while the microVM runs.
    fn execute_streaming(
        &self,
        req: &WorkspaceExecRequest,
        on_vmm_pid: &dyn Fn(u32),
        _on_chunk: &dyn Fn(&str),
    ) -> Result<WorkspaceExecOutcome, BackendError> {
        self.execute_with_pid_hook(req, on_vmm_pid)
    }
}

/// Summary of a stored secret entry (never contains plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSummary {
    pub id: String,
    pub consumer_id: String,
}

/// Pluggable server-side encrypted secret vault manager.
pub trait SecretManager: Send + Sync {
    fn list(&self) -> Result<Vec<SecretSummary>, BackendError>;
    fn set(&self, id: &str, consumer_id: &str, value: &[u8])
    -> Result<SecretSummary, BackendError>;
    fn remove(&self, id: &str) -> Result<bool, BackendError>;
}

/// Summary of a pulled, cached OCI rootfs image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PulledImageInfo {
    pub alias: String,
    pub image_ref: String,
    pub manifest_sha256: String,
    pub rootfs_path: String,
    pub snapshot_id: String,
    pub layer_digests: Vec<String>,
    pub cached_layers_reused: usize,
}

/// Outcome of removing a cached OCI image alias and garbage-collecting unreferenced RO layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovedImageInfo {
    pub alias: String,
    pub removed: bool,
    pub pruned_snapshots: Vec<String>,
}

/// Pluggable server-side OCI Fetcher Box orchestrator invoked without holding `ControlServer`'s state lock.
pub trait ImageManager: Send + Sync {
    fn pull(&self, alias: &str, image_ref: &str) -> Result<PulledImageInfo, BackendError>;
    fn list(&self) -> Result<Vec<PulledImageInfo>, BackendError>;
    fn remove(&self, alias: &str) -> Result<RemovedImageInfo, BackendError>;
}

/// Operator-to-guest interactive I/O event sent over `control.sock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentIoEvent {
    Input(Vec<u8>),
    Resize { rows: u16, cols: u16 },
    StdinEof,
}

/// Server-side launch specification for an interactive zero-NIC Planner Box session.
#[derive(Debug, Clone)]
pub struct AgentSessionRequest {
    pub session_id: String,
    pub volumes: Vec<String>,
    pub rootfs: String,
    pub egress: EgressClass,
    pub command: Vec<String>,
    pub ttl: Duration,
}

/// Terminal outcome returned by an [`AgentSessionExecutor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentSessionOutcome {
    pub exit_code: i32,
    pub timed_out: bool,
}

/// Callback supplied by `ControlServer` to serve a session-scoped `planner.sock` listener.
pub type SpawnPlannerListenerFn =
    Box<dyn FnOnce(UnixListener, Arc<AtomicBool>) -> thread::JoinHandle<()> + Send>;

/// Pluggable server-side interactive Planner Box runner.
pub trait AgentSessionExecutor: Send + Sync {
    fn run_agent_session(
        &self,
        req: &AgentSessionRequest,
        input_rx: mpsc::Receiver<AgentIoEvent>,
        on_output: &(dyn Fn(&[u8]) -> bool + Sync),
        cancel: Arc<AtomicBool>,
        spawn_planner_listener: SpawnPlannerListenerFn,
    ) -> Result<AgentSessionOutcome, BackendError>;
}

/// Caller privilege tier enforced at the Unix socket boundary (`SO_PEERCRED` + op gating).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientRole {
    /// Human operator / local host management plane: permitted all operations.
    Operator,
    /// Untrusted AI planner / Layer 3 workspace proposer: restricted to read-only checks
    /// and speculative CoW branch creation/diff/discard (never policy mutation, commit, or upgrades).
    Planner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlRequest {
    Status {},
    CheckWorkspace {
        workspace: WorkspaceReq,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        override_grant: Option<OverrideGrant>,
    },
    GetHostPolicy {},
    InitVolume {
        name: String,
        mode: VolumeMode,
        #[serde(default)]
        sensitivity: Sensitivity,
        #[serde(default)]
        integrity: Integrity,
    },
    SetVolumeLabels {
        name: String,
        sensitivity: Sensitivity,
        integrity: Integrity,
    },
    AllowRestrictedPolicy {
        policy_id: String,
    },
    RevokeRestrictedPolicy {
        policy_id: String,
    },
    AddOverrideKey {
        pubkey_hex: String,
    },
    UpsertService {
        service: ServiceSpec,
    },
    AddPipe {
        pipe: PipeSpec,
    },
    UpsertSecret {
        secret: SecretSpec,
    },
    BranchVolume {
        volume: String,
        branch_id: String,
        intent: BranchIntent,
        workspace: WorkspaceReq,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        override_grant: Option<OverrideGrant>,
    },
    RunWorkspace {
        volume: String,
        branch_id: String,
        intent: BranchIntent,
        workspace: WorkspaceReq,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        override_grant: Option<OverrideGrant>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rootfs: Option<String>,
        #[serde(default)]
        egress_allow: Vec<EgressTarget>,
        command: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u64>,
        #[serde(default)]
        stream: bool,
    },
    ImportVolume {
        volume: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_entries: Option<usize>,
    },
    ExportVolume {
        volume: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot: Option<String>,
    },
    DiffBranch {
        volume: String,
        branch_id: String,
    },
    DiffBranchPatch {
        branch_id: String,
    },
    SecretList {},
    SecretSet {
        id: String,
        consumer_id: String,
        value_hex: String,
    },
    SecretRemove {
        id: String,
    },
    CommitBranch {
        volume: String,
        branch_id: String,
        #[serde(default)]
        declassify: bool,
    },
    DiscardBranch {
        branch_id: String,
    },
    AttachBranch {
        branch_id: String,
        pid: u32,
    },
    DetachBranch {
        branch_id: String,
    },
    RewindVolume {
        volume: String,
        snapshot: String,
    },
    ImagePull {
        alias: String,
        image_ref: String,
    },
    ImageList {},
    ImageRemove {
        alias: String,
    },
    StartAgentSession {
        volumes: Vec<String>,
        rootfs: String,
        egress: EgressClass,
        #[serde(default)]
        command: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_secs: Option<u64>,
    },
}

impl ControlRequest {
    pub(crate) const fn is_allowed_for(&self, role: ClientRole) -> bool {
        match role {
            ClientRole::Operator => true,
            ClientRole::Planner => matches!(
                self,
                Self::Status {}
                    | Self::CheckWorkspace { .. }
                    | Self::BranchVolume { .. }
                    | Self::RunWorkspace { .. }
                    | Self::DiffBranch { .. }
                    | Self::DiffBranchPatch { .. }
                    | Self::DiscardBranch { .. }
                    | Self::ImageList {}
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidJson,
    RequestTooLarge,
    Unauthorized,
    PolicyDenied,
    StateError,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlResult {
    Status {
        volumes: Vec<Volume>,
        snapshots: Vec<Snapshot>,
        branches: Vec<Branch>,
    },
    CheckWorkspace {
        admitted: bool,
        spec_hash: String,
        reasons: Vec<String>,
    },
    HostPolicy {
        policy: HostPolicy,
    },
    InitVolume {
        volume: Volume,
    },
    BranchVolume {
        volume: String,
        branch_id: String,
        path: String,
    },
    RunWorkspace {
        volume: String,
        branch_id: String,
        exit_code: i32,
        output: String,
        diff: Vec<DiffEntry>,
    },
    DiffBranch {
        volume: String,
        branch_id: String,
        entries: Vec<DiffEntry>,
    },
    DiffBranchPatch {
        volume: String,
        branch_id: String,
        entries: Vec<DiffEntry>,
        patch: String,
        truncated: bool,
    },
    ImportVolume {
        volume: String,
        snapshot: String,
        entries: usize,
        bytes: u64,
    },
    ExportVolume {
        volume: String,
        snapshot: String,
        entries: usize,
        bytes: u64,
    },
    SecretList {
        secrets: Vec<SecretSummary>,
    },
    SecretSet {
        secret: SecretSummary,
    },
    SecretRemove {
        id: String,
        removed: bool,
    },
    CommitBranch {
        volume: String,
        branch_id: String,
        snapshot: String,
        #[serde(default)]
        tainted: bool,
    },
    DiscardBranch {
        branch_id: String,
    },
    AttachBranch {
        branch_id: String,
    },
    DetachBranch {
        branch_id: String,
    },
    RewindVolume {
        volume: Volume,
    },
    ImagePull {
        image: PulledImageInfo,
    },
    ImageList {
        images: Vec<PulledImageInfo>,
    },
    ImageRemove {
        alias: String,
        removed: bool,
        pruned_snapshots: Vec<String>,
    },
    AgentSession {
        session_id: String,
        exit_code: i32,
        timed_out: bool,
    },
}

/// Client-to-server streaming frame sent after `ControlResponse::AgentStarted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentFrame {
    Input { data_hex: String },
    Resize { rows: u16, cols: u16 },
    StdinEof {},
    Close {},
}

/// Client-to-server streaming frame sent after `ControlRequest::ImportVolume` receives `Ready`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case", deny_unknown_fields)]
pub enum ImportFrame {
    Dir { path: String, mode: u32 },
    FileBegin { path: String, mode: u32, size: u64 },
    FileChunk { data_hex: String },
    FileEnd {},
    Symlink { path: String, target: String },
    Finish {},
    Abort { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlResponse {
    Ready {},
    Chunk {
        data: String,
    },
    ExportDir {
        path: String,
        mode: u32,
    },
    ExportFileBegin {
        path: String,
        mode: u32,
        size: u64,
    },
    ExportFileChunk {
        data_hex: String,
    },
    ExportFileEnd {},
    ExportSymlink {
        path: String,
        target: String,
    },
    AgentStarted {
        session_id: String,
    },
    AgentOutput {
        data_hex: String,
    },
    Ok {
        result: ControlResult,
    },
    Error {
        code: ErrorCode,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spec_hash: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reasons: Vec<String>,
    },
}

impl ControlResponse {
    pub(crate) fn ok(result: ControlResult) -> Self {
        Self::Ok { result }
    }

    pub(crate) fn err(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Error {
            code,
            message: message.into(),
            spec_hash: None,
            reasons: Vec::new(),
        }
    }

    pub(crate) fn policy_denied(
        message: impl Into<String>,
        spec_hash: String,
        reasons: Vec<String>,
    ) -> Self {
        Self::Error {
            code: ErrorCode::PolicyDenied,
            message: message.into(),
            spec_hash: Some(spec_hash),
            reasons,
        }
    }
}
