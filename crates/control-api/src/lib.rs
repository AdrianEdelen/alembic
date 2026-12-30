//! Typed Layer 3 Control API served as newline-delimited JSON-RPC over a Unix domain socket.

pub mod peer_cred;

pub use peer_cred::{
    PeerCred, current_euid, install_shutdown_handler, peer_cred, peer_in_any_group,
    resolve_group_gid_from_etc, resolve_user_from_passwd,
};
pub use server::{
    ACCEPT_ERROR_BACKOFF, ACCEPT_POLL_INTERVAL, BackendError, BoundSocketGuard,
    CLIENT_TIMEOUT_SLACK_SECS, ClientRole, ControlRequest, ControlResponse, ControlResult,
    ControlServer, DEFAULT_CONTROL_SOCKET, DEFAULT_PLANNER_SOCKET, EgressTarget, ErrorCode,
    IMAGE_PULL_TIMEOUT_SECS, ImageManager, ImportFrame, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    MAX_RUN_TIMEOUT_SECS, MAX_SECRET_BYTES, PulledImageInfo, SHUTDOWN_DRAIN_TIMEOUT,
    STREAM_IO_TIMEOUT, SecretManager, SecretSummary, WorkspaceExecOutcome, WorkspaceExecRequest,
    WorkspaceExecutor, bind_unix_socket, call_unix, call_unix_export, call_unix_import,
    call_unix_streaming, call_unix_with_timeout, handle_unix_stream_for_role,
    serve_unix_listener_for_role, serve_unix_listener_while,
};

#[forbid(unsafe_code)]
mod server {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::fmt;
    use std::fs::{self};
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use alembic_gatekeeper::persist::{decode_hex_vec, encode_hex};
    use alembic_gatekeeper::{
        ActiveLease, EgressClass, HostPolicy, HostPolicyError, Integrity, LeaseKind, MountIntent,
        OverrideGrant, PipeSpec, SecretSpec, Sensitivity, ServiceSpec, SessionGrant, SystemSpec,
        VolumeSpec, WorkspaceReq, admit_workspace_with_keys, validate_id,
    };
    use serde::{Deserialize, Serialize};
    use state_btrfs::{
        Branch, BranchIntent, CoWDriver, DiffEntry, ExportEvent, ImportStagingWriter, Lease,
        Snapshot, StateError, StateManager, StatusReport, TransferLimits, Volume, VolumeMode,
        walk_export_tree,
    };
    use zeroize::Zeroizing;

    use crate::peer_cred;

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
    pub const IMAGE_PULL_TIMEOUT_SECS: u64 = 300;
    pub const CLIENT_TIMEOUT_SLACK_SECS: u64 = 30;
    pub const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);
    pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(10);
    pub const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
    pub const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(60);

    const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(10);
    const MAX_CONCURRENT_CLIENTS: usize = 32;
    const PLANNER_MAX_ACTIVE_BRANCHES: usize = 4;
    const PLANNER_RATE_LIMIT_MAX_REQS: usize = 60;
    const PLANNER_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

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
    }

    /// Outcome returned by a server-side `WorkspaceExecutor`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WorkspaceExecOutcome {
        pub exit_code: i32,
        pub output: String,
    }

    /// Pluggable server-side VM/sandbox runner invoked without holding `ControlServer`'s state lock.
    pub trait WorkspaceExecutor: Send + Sync {
        fn execute(&self, req: &WorkspaceExecRequest)
        -> Result<WorkspaceExecOutcome, BackendError>;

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
        fn set(
            &self,
            id: &str,
            consumer_id: &str,
            value: &[u8],
        ) -> Result<SecretSummary, BackendError>;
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

    /// Pluggable server-side OCI Fetcher Box orchestrator invoked without holding `ControlServer`'s state lock.
    pub trait ImageManager: Send + Sync {
        fn pull(&self, alias: &str, image_ref: &str) -> Result<PulledImageInfo, BackendError>;
        fn list(&self) -> Result<Vec<PulledImageInfo>, BackendError>;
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
    }

    impl ControlRequest {
        const fn is_allowed_for(&self, role: ClientRole) -> bool {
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
        fn ok(result: ControlResult) -> Self {
            Self::Ok { result }
        }

        fn err(code: ErrorCode, message: impl Into<String>) -> Self {
            Self::Error {
                code,
                message: message.into(),
                spec_hash: None,
                reasons: Vec::new(),
            }
        }

        fn policy_denied(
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

    #[derive(Default)]
    struct PlannerSession {
        read_sensitive: bool,
        read_untrusted: bool,
        sensitive_volumes_read: BTreeSet<String>,
        session_grant: Option<SessionGrant>,
        requests: VecDeque<Instant>,
    }

    struct PlannerLimits {
        max_active_branches: usize,
        rate_limit_max: usize,
        rate_limit_window: Duration,
    }

    impl Default for PlannerLimits {
        fn default() -> Self {
            Self {
                max_active_branches: PLANNER_MAX_ACTIVE_BRANCHES,
                rate_limit_max: PLANNER_RATE_LIMIT_MAX_REQS,
                rate_limit_window: PLANNER_RATE_LIMIT_WINDOW,
            }
        }
    }

    struct Backend<D: CoWDriver> {
        state: StateManager<D>,
        planner_sessions: BTreeMap<u32, PlannerSession>,
    }

    /// Thread-safe Layer 3 Control API server backing the unified atomic `StateManager` store.
    pub struct ControlServer<D: CoWDriver> {
        backend: Mutex<Backend<D>>,
        operator_uids: Vec<u32>,
        operator_gids: Vec<u32>,
        planner_uids: Vec<u32>,
        executor: Option<Arc<dyn WorkspaceExecutor>>,
        image_manager: Option<Arc<dyn ImageManager>>,
        secret_manager: Option<Arc<dyn SecretManager>>,
        planner_limits: PlannerLimits,
    }

    impl<D: CoWDriver> ControlServer<D> {
        /// Create a server authorizing the current effective UID for both `Operator` and `Planner` roles.
        pub fn new(state: StateManager<D>) -> Self {
            let uid = peer_cred::current_euid();
            Self::with_uids(state, vec![uid], vec![uid])
        }

        /// Create a server with separate `SO_PEERCRED` UID allowlists for `Operator` and `Planner` sockets.
        pub fn with_uids(
            state: StateManager<D>,
            operator_uids: Vec<u32>,
            planner_uids: Vec<u32>,
        ) -> Self {
            Self {
                backend: Mutex::new(Backend {
                    state,
                    planner_sessions: BTreeMap::new(),
                }),
                operator_uids,
                operator_gids: Vec::new(),
                planner_uids,
                executor: None,
                image_manager: None,
                secret_manager: None,
                planner_limits: PlannerLimits::default(),
            }
        }

        /// Authorize additional Unix groups (e.g. `alembic`) for `ClientRole::Operator` over `SO_PEERCRED`.
        /// Any distinct UID listed in `planner_uids` (and not `operator_uids`) is always denied `Operator`.
        pub fn with_operator_gids(mut self, gids: Vec<u32>) -> Self {
            self.operator_gids = gids;
            self
        }

        /// Attach a server-side `WorkspaceExecutor` for `ControlRequest::RunWorkspace`.
        pub fn with_executor(mut self, executor: Arc<dyn WorkspaceExecutor>) -> Self {
            self.executor = Some(executor);
            self
        }

        /// Attach a server-side `ImageManager` for `ImagePull` and `ImageList`.
        pub fn with_image_manager(mut self, manager: Arc<dyn ImageManager>) -> Self {
            self.image_manager = Some(manager);
            self
        }

        /// Attach a server-side `SecretManager` for `SecretList`, `SecretSet`, and `SecretRemove`.
        pub fn with_secret_manager(mut self, manager: Arc<dyn SecretManager>) -> Self {
            self.secret_manager = Some(manager);
            self
        }

        /// Override default planner active-branch and request-rate limits.
        pub fn with_planner_limits(
            mut self,
            max_branches: usize,
            rate_limit_max: usize,
            rate_limit_window: Duration,
        ) -> Self {
            self.planner_limits = PlannerLimits {
                max_active_branches: max_branches,
                rate_limit_max,
                rate_limit_window,
            };
            self
        }

        /// Return the list of Unix UIDs permitted for `role` over `SO_PEERCRED`.
        pub fn allowed_uids_for_role(&self, role: ClientRole) -> &[u32] {
            match role {
                ClientRole::Operator => &self.operator_uids,
                ClientRole::Planner => &self.planner_uids,
            }
        }

        /// Bind an ephemeral in-memory `SessionGrant` to `peer_uid` for `ClientRole::Planner`.
        pub fn bind_planner_session(&self, peer_uid: u32, grant: SessionGrant) {
            if let Ok(mut guard) = self.backend.lock() {
                let sess = guard.planner_sessions.entry(peer_uid).or_default();
                sess.session_grant = Some(grant);
            }
        }

        /// Immediately revoke any in-memory `SessionGrant` and taint state for `peer_uid`.
        pub fn revoke_planner_session(&self, peer_uid: u32) {
            if let Ok(mut guard) = self.backend.lock() {
                guard.planner_sessions.remove(&peer_uid);
            }
        }

        /// Return `true` if `cred` is authorized to act as `role`.
        /// Distinct planner UIDs can never escalate to `Operator` via supplementary group membership.
        pub fn is_peer_authorized(&self, role: ClientRole, cred: peer_cred::PeerCred) -> bool {
            match role {
                ClientRole::Planner => self.planner_uids.contains(&cred.uid),
                ClientRole::Operator => {
                    if self.operator_uids.contains(&cred.uid) {
                        return true;
                    }
                    if self.planner_uids.contains(&cred.uid) {
                        return false;
                    }
                    if self.operator_gids.contains(&cred.gid) {
                        return true;
                    }
                    !self.operator_gids.is_empty()
                        && peer_cred::peer_in_any_group(cred, &self.operator_gids)
                }
            }
        }

        /// Auto-seed any volume present in `StateManager` without a `HostPolicy` entry using the
        /// strictest fail-closed default (`Sensitivity::Sensitive`, `Integrity::Untrusted`).
        pub fn reconcile_policy(&self) -> Result<usize, String> {
            let mut guard = self
                .backend
                .lock()
                .map_err(|_| "control backend lock poisoned".to_string())?;
            guard.state.reconcile_policy().map_err(|e| e.to_string())
        }

        /// Parse and dispatch one raw JSON request line as `ClientRole::Operator`.
        pub fn handle_raw_line(&self, raw: &[u8]) -> ControlResponse {
            self.handle_raw_line_as(ClientRole::Operator, raw)
        }

        /// Parse and dispatch one raw JSON request line under `role`, enforcing `MAX_REQUEST_BYTES`
        /// and strict schema validation before execution.
        pub fn handle_raw_line_as(&self, role: ClientRole, raw: &[u8]) -> ControlResponse {
            self.handle_raw_line_as_peer(role, peer_cred::current_euid(), raw)
        }

        /// Parse and dispatch one raw JSON request line under `role` attributed to kernel `peer_uid`.
        pub fn handle_raw_line_as_peer(
            &self,
            role: ClientRole,
            peer_uid: u32,
            raw: &[u8],
        ) -> ControlResponse {
            self.handle_raw_line_as_peer_streaming(role, peer_uid, raw, &|_| {})
        }

        /// Variant of [`handle_raw_line_as_peer`] forwarding live chunks when `stream: true`.
        pub fn handle_raw_line_as_peer_streaming(
            &self,
            role: ClientRole,
            peer_uid: u32,
            raw: &[u8],
            on_chunk: &dyn Fn(&str),
        ) -> ControlResponse {
            if raw.len() > MAX_REQUEST_BYTES {
                return ControlResponse::err(
                    ErrorCode::RequestTooLarge,
                    format!("request exceeds {MAX_REQUEST_BYTES} byte limit"),
                );
            }
            let req: ControlRequest = match serde_json::from_slice(raw) {
                Ok(req) => req,
                Err(err) => {
                    return ControlResponse::err(
                        ErrorCode::InvalidJson,
                        format!("invalid JSON: {err}"),
                    );
                }
            };
            self.handle_request_as_peer_streaming(role, peer_uid, req, on_chunk)
        }

        /// Execute a validated `ControlRequest` as `ClientRole::Operator`.
        pub fn handle_request(&self, req: ControlRequest) -> ControlResponse {
            self.handle_request_as_peer(ClientRole::Operator, peer_cred::current_euid(), req)
        }

        /// Execute a validated `ControlRequest` enforcing strict `ClientRole` privilege gating.
        pub fn handle_request_as(&self, role: ClientRole, req: ControlRequest) -> ControlResponse {
            self.handle_request_as_peer(role, peer_cred::current_euid(), req)
        }

        /// Execute a validated `ControlRequest` enforcing `ClientRole` gating and per-UID planner
        /// limits and session-level taint tracking.
        pub fn handle_request_as_peer(
            &self,
            role: ClientRole,
            peer_uid: u32,
            req: ControlRequest,
        ) -> ControlResponse {
            self.handle_request_as_peer_streaming(role, peer_uid, req, &|_| {})
        }

        /// Variant of [`handle_request_as_peer`] forwarding live output chunks when `stream: true`.
        pub fn handle_request_as_peer_streaming(
            &self,
            role: ClientRole,
            peer_uid: u32,
            req: ControlRequest,
            on_chunk: &dyn Fn(&str),
        ) -> ControlResponse {
            if !req.is_allowed_for(role) {
                return ControlResponse::err(
                    ErrorCode::Unauthorized,
                    "operation requires operator role",
                );
            }

            if let ControlRequest::ImagePull { alias, image_ref } = req {
                let Some(mgr) = self.image_manager.as_deref() else {
                    return ControlResponse::err(
                        ErrorCode::Internal,
                        "server has no OCI ImageManager configured",
                    );
                };
                return match mgr.pull(&alias, &image_ref) {
                    Ok(image) => ControlResponse::ok(ControlResult::ImagePull { image }),
                    Err(err) => {
                        let (code, msg) = err.into_error_parts();
                        ControlResponse::err(code, msg)
                    }
                };
            }

            if let ControlRequest::ImageList {} = req {
                if role == ClientRole::Planner {
                    let Ok(mut guard) = self.backend.lock() else {
                        return ControlResponse::err(
                            ErrorCode::Internal,
                            "control backend lock poisoned",
                        );
                    };
                    if let Some(resp) =
                        check_planner_rate_limit(&mut guard, peer_uid, &self.planner_limits)
                    {
                        return resp;
                    }
                }
                let Some(mgr) = self.image_manager.as_deref() else {
                    return ControlResponse::ok(ControlResult::ImageList { images: Vec::new() });
                };
                return match mgr.list() {
                    Ok(images) => ControlResponse::ok(ControlResult::ImageList { images }),
                    Err(err) => {
                        let (code, msg) = err.into_error_parts();
                        ControlResponse::err(code, msg)
                    }
                };
            }

            if let ControlRequest::RunWorkspace {
                volume,
                branch_id,
                intent,
                workspace,
                override_grant,
                rootfs,
                egress_allow,
                command,
                timeout_secs,
                stream,
            } = req
            {
                let sink: &dyn Fn(&str) = if stream { on_chunk } else { &|_| {} };
                return handle_run_workspace(
                    &self.backend,
                    self.executor.as_deref(),
                    &self.planner_limits,
                    role,
                    peer_uid,
                    RunWorkspaceArgs {
                        volume,
                        branch_id,
                        intent,
                        workspace,
                        override_grant,
                        rootfs,
                        egress_allow,
                        command,
                        timeout_secs,
                    },
                    sink,
                );
            }

            let Ok(mut guard) = self.backend.lock() else {
                return ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
            };

            if role == ClientRole::Planner
                && let Some(resp) =
                    check_planner_rate_limit(&mut guard, peer_uid, &self.planner_limits)
            {
                return resp;
            }

            match req {
                ControlRequest::RunWorkspace { .. }
                | ControlRequest::ImagePull { .. }
                | ControlRequest::ImageList {} => unreachable!(),
                ControlRequest::SecretList {} => {
                    let Some(mgr) = self.secret_manager.as_deref() else {
                        return ControlResponse::err(
                            ErrorCode::Internal,
                            "server has no SecretManager configured",
                        );
                    };
                    match mgr.list() {
                        Ok(secrets) => ControlResponse::ok(ControlResult::SecretList { secrets }),
                        Err(err) => {
                            let (code, msg) = err.into_error_parts();
                            ControlResponse::err(code, msg)
                        }
                    }
                }
                ControlRequest::SecretSet {
                    id,
                    consumer_id,
                    value_hex,
                } => {
                    let Some(mgr) = self.secret_manager.as_deref() else {
                        return ControlResponse::err(
                            ErrorCode::Internal,
                            "server has no SecretManager configured",
                        );
                    };
                    if let Err(detail) = validate_id(&id) {
                        return map_policy_err(HostPolicyError::InvalidId {
                            kind: "secret",
                            detail,
                        });
                    }
                    if let Err(detail) = validate_id(&consumer_id) {
                        return map_policy_err(HostPolicyError::InvalidId {
                            kind: "secret_consumer",
                            detail,
                        });
                    }
                    let value = match decode_hex_secret(&value_hex) {
                        Ok(v) => v,
                        Err(msg) => return ControlResponse::err(ErrorCode::InvalidJson, msg),
                    };
                    let secret = match mgr.set(&id, &consumer_id, &value) {
                        Ok(s) => s,
                        Err(err) => {
                            let (code, msg) = err.into_error_parts();
                            return ControlResponse::err(code, msg);
                        }
                    };
                    if let Err(e) = guard
                        .state
                        .update_policy(|p| p.upsert_secret(SecretSpec { id: id.clone() }))
                    {
                        let _ = mgr.remove(&id);
                        return map_state_err(e);
                    }
                    ControlResponse::ok(ControlResult::SecretSet { secret })
                }
                ControlRequest::SecretRemove { id } => {
                    let Some(mgr) = self.secret_manager.as_deref() else {
                        return ControlResponse::err(
                            ErrorCode::Internal,
                            "server has no SecretManager configured",
                        );
                    };
                    if let Err(detail) = validate_id(&id) {
                        return map_policy_err(HostPolicyError::InvalidId {
                            kind: "secret",
                            detail,
                        });
                    }
                    let removed = match mgr.remove(&id) {
                        Ok(r) => r,
                        Err(err) => {
                            let (code, msg) = err.into_error_parts();
                            return ControlResponse::err(code, msg);
                        }
                    };
                    if let Err(e) = guard.state.update_policy(|p| {
                        p.secrets.retain(|s| s.id != id);
                        Ok(())
                    }) {
                        return map_state_err(e);
                    }
                    ControlResponse::ok(ControlResult::SecretRemove { id, removed })
                }
                ControlRequest::ImportVolume { .. } | ControlRequest::ExportVolume { .. } => {
                    ControlResponse::err(
                        ErrorCode::InvalidJson,
                        "ImportVolume/ExportVolume require a streaming Unix socket connection",
                    )
                }
                ControlRequest::DiffBranchPatch { branch_id } => {
                    if role == ClientRole::Planner {
                        if let Some(resp) = check_planner_branch_owner(&mut guard, &branch_id) {
                            return resp;
                        }
                        if let Ok(st) = guard.state.status()
                            && let Some(br) = st.branches.iter().find(|b| b.id == branch_id)
                        {
                            let vol_name = br.volume.clone();
                            if let Some(resp) =
                                check_planner_volume_scope(&guard, peer_uid, &[&vol_name])
                            {
                                return resp;
                            }
                            if let Some(resp) =
                                check_planner_taint_volume_read(&mut guard, peer_uid, &vol_name)
                            {
                                return resp;
                            }
                        }
                    }
                    match guard.state.diff_branch_patch(&branch_id) {
                        Ok(bp) => {
                            if role == ClientRole::Planner {
                                let sens = is_volume_sensitive(&mut guard, &bp.volume);
                                let untr = is_volume_untrusted(&mut guard, &bp.volume);
                                let sens_vols = if sens {
                                    vec![bp.volume.clone()]
                                } else {
                                    Vec::new()
                                };
                                record_planner_taint(&mut guard, peer_uid, &sens_vols, untr);
                            }
                            ControlResponse::ok(ControlResult::DiffBranchPatch {
                                volume: bp.volume,
                                branch_id: bp.branch_id,
                                entries: bp.entries,
                                patch: bp.patch,
                                truncated: bp.truncated,
                            })
                        }
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::Status {} => handle_status(&mut guard),
                ControlRequest::GetHostPolicy {} => match guard.state.policy() {
                    Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                    Err(e) => map_state_err(e),
                },
                ControlRequest::CheckWorkspace {
                    mut workspace,
                    override_grant,
                } => {
                    let mut worker_session = None;
                    if role == ClientRole::Planner {
                        if !workspace.secrets.is_empty() {
                            return ControlResponse::err(
                                ErrorCode::Unauthorized,
                                "planner cannot request secrets",
                            );
                        }
                        workspace.integrity = Integrity::Untrusted;
                        let vol_refs: Vec<&str> = workspace
                            .mounts
                            .iter()
                            .map(|m| m.volume_id.as_str())
                            .collect();
                        if let Some(resp) = check_planner_volume_scope(&guard, peer_uid, &vol_refs)
                        {
                            return resp;
                        }
                        if let Some(resp) =
                            check_planner_taint_workspace(&mut guard, peer_uid, &workspace)
                        {
                            return resp;
                        }
                        worker_session = planner_worker_grant(&guard, peer_uid);
                    }
                    handle_check_workspace(&mut guard, workspace, override_grant, worker_session)
                }
                ControlRequest::InitVolume {
                    name,
                    mode,
                    sensitivity,
                    integrity,
                } => handle_init_volume(&mut guard, name, mode, sensitivity, integrity),
                ControlRequest::SetVolumeLabels {
                    name,
                    sensitivity,
                    integrity,
                } => handle_set_volume_labels(&mut guard, &name, sensitivity, integrity),
                ControlRequest::AllowRestrictedPolicy { policy_id } => {
                    match guard
                        .state
                        .update_policy(|p| p.allow_restricted_tainted_policy(policy_id))
                    {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::RevokeRestrictedPolicy { policy_id } => {
                    if let Err(detail) = validate_id(&policy_id) {
                        return map_policy_err(HostPolicyError::InvalidId {
                            kind: "policy",
                            detail,
                        });
                    }
                    match guard.state.update_policy(|p| {
                        p.revoke_restricted_tainted_policy(&policy_id);
                        Ok(())
                    }) {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::AddOverrideKey { pubkey_hex } => {
                    match guard
                        .state
                        .update_policy(|p| p.add_trusted_override_pubkey(pubkey_hex))
                    {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::UpsertService { service } => {
                    match guard.state.update_policy(|p| p.upsert_service(service)) {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::AddPipe { pipe } => {
                    match guard.state.update_policy(|p| p.add_pipe(pipe)) {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::UpsertSecret { secret } => {
                    match guard.state.update_policy(|p| p.upsert_secret(secret)) {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::BranchVolume {
                    volume,
                    branch_id,
                    intent,
                    mut workspace,
                    override_grant,
                } => {
                    let mut worker_session = None;
                    if role == ClientRole::Planner {
                        if intent == BranchIntent::Maint {
                            return ControlResponse::err(
                                ErrorCode::Unauthorized,
                                "planner cannot acquire exclusive maintenance leases",
                            );
                        }
                        if !workspace.secrets.is_empty() {
                            return ControlResponse::err(
                                ErrorCode::Unauthorized,
                                "planner cannot request secrets",
                            );
                        }
                        workspace.integrity = Integrity::Untrusted;
                        let mut vol_refs: Vec<&str> = workspace
                            .mounts
                            .iter()
                            .map(|m| m.volume_id.as_str())
                            .collect();
                        vol_refs.push(&volume);
                        if let Some(resp) = check_planner_volume_scope(&guard, peer_uid, &vol_refs)
                        {
                            return resp;
                        }
                        if let Some(resp) =
                            check_planner_taint_workspace(&mut guard, peer_uid, &workspace)
                        {
                            return resp;
                        }
                        if let Some(resp) =
                            check_planner_branch_cap(&mut guard, &self.planner_limits)
                        {
                            return resp;
                        }
                        worker_session = planner_worker_grant(&guard, peer_uid);
                    }
                    handle_branch_volume(
                        &mut guard,
                        role,
                        peer_uid,
                        &volume,
                        &branch_id,
                        intent,
                        workspace,
                        override_grant,
                        worker_session,
                    )
                }
                ControlRequest::DiffBranch { volume, branch_id } => {
                    if role == ClientRole::Planner {
                        if let Some(resp) = check_planner_branch_owner(&mut guard, &branch_id) {
                            return resp;
                        }
                        if let Some(resp) = check_planner_volume_scope(&guard, peer_uid, &[&volume])
                        {
                            return resp;
                        }
                        if let Some(resp) =
                            check_planner_taint_volume_read(&mut guard, peer_uid, &volume)
                        {
                            return resp;
                        }
                    }
                    match guard.state.diff_branch(&volume, &branch_id) {
                        Ok(entries) => {
                            if role == ClientRole::Planner {
                                let sens = is_volume_sensitive(&mut guard, &volume);
                                let untr = is_volume_untrusted(&mut guard, &volume);
                                let sens_vols = if sens {
                                    vec![volume.clone()]
                                } else {
                                    Vec::new()
                                };
                                record_planner_taint(&mut guard, peer_uid, &sens_vols, untr);
                            }
                            ControlResponse::ok(ControlResult::DiffBranch {
                                volume,
                                branch_id,
                                entries,
                            })
                        }
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::CommitBranch {
                    volume,
                    branch_id,
                    declassify,
                } => handle_commit_branch(&mut guard, volume, branch_id, declassify),
                ControlRequest::DiscardBranch { branch_id } => {
                    if role == ClientRole::Planner
                        && let Some(resp) = check_planner_branch_owner(&mut guard, &branch_id)
                    {
                        return resp;
                    }
                    match guard.state.discard_branch(&branch_id) {
                        Ok(()) => ControlResponse::ok(ControlResult::DiscardBranch { branch_id }),
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::AttachBranch { branch_id, pid } => {
                    match guard.state.attach_branch(&branch_id, pid) {
                        Ok(()) => ControlResponse::ok(ControlResult::AttachBranch { branch_id }),
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::DetachBranch { branch_id } => {
                    match guard.state.detach_branch(&branch_id) {
                        Ok(()) => ControlResponse::ok(ControlResult::DetachBranch { branch_id }),
                        Err(e) => map_state_err(e),
                    }
                }
                ControlRequest::RewindVolume { volume, snapshot } => {
                    handle_rewind_volume(&mut guard, volume, snapshot)
                }
            }
        }
    }

    fn current_epoch_s() -> u64 {
        // Fail closed on clock read errors so expired OverrideGrants are never treated as valid.
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(u64::MAX, |d| d.as_secs())
    }

    fn branch_intent_to_mount_intent(intent: BranchIntent) -> MountIntent {
        match intent {
            BranchIntent::Commit => MountIntent::BranchCommit,
            BranchIntent::Discard => MountIntent::ForkDiscard,
            BranchIntent::Maint => MountIntent::ExclusiveMaintenance,
        }
    }

    fn live_active_leases(status: &StatusReport) -> Vec<ActiveLease> {
        let mut leases = Vec::new();
        for vol in &status.volumes {
            match &vol.lease {
                Lease::None => {}
                Lease::Permanent(holder) => leases.push(ActiveLease {
                    volume_id: vol.name.clone(),
                    holder: holder.clone(),
                    kind: LeaseKind::Permanent,
                    branch_id: None,
                }),
                Lease::Maint(branch) => leases.push(ActiveLease {
                    volume_id: vol.name.clone(),
                    holder: branch.clone(),
                    kind: LeaseKind::Maint,
                    branch_id: Some(branch.clone()),
                }),
            }
        }
        for br in &status.branches {
            if br.intent == BranchIntent::Commit {
                leases.push(ActiveLease {
                    volume_id: br.volume.clone(),
                    holder: br.id.clone(),
                    kind: LeaseKind::Branch,
                    branch_id: Some(br.id.clone()),
                });
            }
        }
        leases
    }

    type ApiErr = (ErrorCode, String);

    struct AssembledSpec {
        spec: SystemSpec,
        keys: Vec<[u8; 32]>,
    }

    fn check_planner_rate_limit<D: CoWDriver>(
        backend: &mut Backend<D>,
        peer_uid: u32,
        limits: &PlannerLimits,
    ) -> Option<ControlResponse> {
        let now = Instant::now();
        let window = limits.rate_limit_window;
        let session = backend.planner_sessions.entry(peer_uid).or_default();
        while let Some(&front) = session.requests.front() {
            if now.saturating_duration_since(front) >= window {
                session.requests.pop_front();
            } else {
                break;
            }
        }
        if session.requests.len() >= limits.rate_limit_max {
            return Some(ControlResponse::err(
                ErrorCode::PolicyDenied,
                format!(
                    "planner rate limit exceeded ({} requests per {}s)",
                    limits.rate_limit_max,
                    window.as_secs()
                ),
            ));
        }
        session.requests.push_back(now);
        None
    }

    fn planner_worker_grant<D: CoWDriver>(
        backend: &Backend<D>,
        peer_uid: u32,
    ) -> Option<SessionGrant> {
        backend
            .planner_sessions
            .get(&peer_uid)
            .and_then(|s| s.session_grant.clone())
            .map(|mut g| {
                g.is_worker = true;
                g
            })
    }

    fn check_planner_volume_scope<D: CoWDriver>(
        backend: &Backend<D>,
        peer_uid: u32,
        volumes: &[&str],
    ) -> Option<ControlResponse> {
        let grant = backend
            .planner_sessions
            .get(&peer_uid)
            .and_then(|s| s.session_grant.as_ref())?;
        for vol in volumes {
            if !grant.attached_volumes.iter().any(|v| v == *vol) {
                return Some(ControlResponse::err(
                    ErrorCode::PolicyDenied,
                    format!(
                        "planner session '{}' is not attached to volume '{vol}'",
                        grant.session_id
                    ),
                ));
            }
        }
        None
    }

    fn check_planner_taint_volume_read<D: CoWDriver>(
        backend: &mut Backend<D>,
        peer_uid: u32,
        volume: &str,
    ) -> Option<ControlResponse> {
        let (read_sensitive, read_untrusted, already_read) = backend
            .planner_sessions
            .get(&peer_uid)
            .map(|s| {
                (
                    s.read_sensitive,
                    s.read_untrusted,
                    s.sensitive_volumes_read.contains(volume),
                )
            })
            .unwrap_or((false, false, false));
        if already_read {
            return None;
        }
        if read_sensitive && is_volume_untrusted(backend, volume) {
            return Some(ControlResponse::err(
                ErrorCode::PolicyDenied,
                format!(
                    "planner session tainted by sensitive read cannot read untrusted volume '{volume}'"
                ),
            ));
        }
        if read_untrusted && is_volume_sensitive(backend, volume) {
            return Some(ControlResponse::err(
                ErrorCode::PolicyDenied,
                format!(
                    "planner session tainted by untrusted input cannot read sensitive volume '{volume}'"
                ),
            ));
        }
        None
    }

    fn check_planner_taint_workspace<D: CoWDriver>(
        backend: &mut Backend<D>,
        peer_uid: u32,
        workspace: &WorkspaceReq,
    ) -> Option<ControlResponse> {
        let read_sensitive = backend
            .planner_sessions
            .get(&peer_uid)
            .is_some_and(|s| s.read_sensitive);
        if workspace.egress != EgressClass::None && read_sensitive {
            return Some(ControlResponse::err(
                ErrorCode::PolicyDenied,
                "planner session tainted by prior sensitive read cannot request non-none egress",
            ));
        }
        for m in &workspace.mounts {
            if m.intent.reads_volume()
                && let Some(resp) = check_planner_taint_volume_read(backend, peer_uid, &m.volume_id)
            {
                return Some(resp);
            }
        }
        None
    }

    fn check_planner_branch_cap<D: CoWDriver>(
        backend: &mut Backend<D>,
        limits: &PlannerLimits,
    ) -> Option<ControlResponse> {
        let status = match backend.state.status() {
            Ok(s) => s,
            Err(e) => return Some(map_state_err(e)),
        };
        let active = status
            .branches
            .iter()
            .filter(|b| b.created_by_planner)
            .count();
        if active >= limits.max_active_branches {
            return Some(ControlResponse::err(
                ErrorCode::PolicyDenied,
                format!(
                    "planner active branch cap reached ({active}/{})",
                    limits.max_active_branches
                ),
            ));
        }
        None
    }

    fn is_volume_sensitive<D: CoWDriver>(backend: &mut Backend<D>, volume: &str) -> bool {
        let Ok(policy) = backend.state.policy() else {
            return true;
        };
        policy
            .volumes
            .iter()
            .find(|v| v.id == volume)
            .is_none_or(|v| v.sensitivity == Sensitivity::Sensitive)
    }

    fn is_volume_untrusted<D: CoWDriver>(backend: &mut Backend<D>, volume: &str) -> bool {
        let Ok(policy) = backend.state.policy() else {
            return true;
        };
        policy
            .volumes
            .iter()
            .find(|v| v.id == volume)
            .is_none_or(|v| v.integrity == Integrity::Untrusted)
    }

    fn collect_sensitive_volumes_read<D: CoWDriver>(
        backend: &mut Backend<D>,
        workspace: &WorkspaceReq,
    ) -> Vec<String> {
        let mut vols = Vec::new();
        for m in &workspace.mounts {
            if m.intent.reads_volume() && is_volume_sensitive(backend, &m.volume_id) {
                vols.push(m.volume_id.clone());
            }
        }
        vols
    }

    fn workspace_reads_untrusted<D: CoWDriver>(
        backend: &mut Backend<D>,
        workspace: &WorkspaceReq,
    ) -> bool {
        workspace.egress != EgressClass::None
            || workspace
                .mounts
                .iter()
                .any(|m| m.intent.reads_volume() && is_volume_untrusted(backend, &m.volume_id))
    }

    fn record_planner_taint<D: CoWDriver>(
        backend: &mut Backend<D>,
        peer_uid: u32,
        sensitive_vols: &[String],
        untrusted: bool,
    ) {
        if sensitive_vols.is_empty() && !untrusted {
            return;
        }
        let sess = backend.planner_sessions.entry(peer_uid).or_default();
        if !sensitive_vols.is_empty() {
            sess.read_sensitive = true;
            for v in sensitive_vols {
                sess.sensitive_volumes_read.insert(v.clone());
            }
        }
        if untrusted {
            sess.read_untrusted = true;
        }
    }

    fn check_planner_branch_owner<D: CoWDriver>(
        backend: &mut Backend<D>,
        branch_id: &str,
    ) -> Option<ControlResponse> {
        let status = match backend.state.status() {
            Ok(s) => s,
            Err(e) => return Some(map_state_err(e)),
        };
        if let Some(branch) = status.branches.iter().find(|b| b.id == branch_id)
            && !branch.created_by_planner
        {
            return Some(ControlResponse::err(
                ErrorCode::Unauthorized,
                format!("planner cannot diff or discard operator branch '{branch_id}'"),
            ));
        }
        None
    }

    fn assemble_authoritative_spec(
        policy: &HostPolicy,
        status: &StatusReport,
        workspace: WorkspaceReq,
        override_grant: Option<OverrideGrant>,
        session_grant: Option<SessionGrant>,
    ) -> Result<AssembledSpec, ApiErr> {
        let mut effective_policy = policy.clone();
        for live_vol in &status.volumes {
            let live_mode = live_vol.mode;
            let Some(policy_vol) = effective_policy
                .volumes
                .iter()
                .find(|v| v.id == live_vol.name)
            else {
                // Fail-closed fallback if a volume exists without a HostPolicy entry.
                effective_policy
                    .upsert_volume(VolumeSpec {
                        id: live_vol.name.clone(),
                        mode: live_mode,
                        sensitivity: Sensitivity::Sensitive,
                        integrity: Integrity::Untrusted,
                    })
                    .map_err(policy_err_parts)?;
                continue;
            };
            if policy_vol.mode != live_mode {
                return Err((
                    ErrorCode::PolicyDenied,
                    format!(
                        "HostPolicy volume '{}' mode {:?} conflicts with live StateManager mode {:?}",
                        live_vol.name, policy_vol.mode, live_mode
                    ),
                ));
            }
        }

        let keys = effective_policy
            .trusted_override_pubkeys()
            .map_err(policy_err_parts)?;
        let live_leases = live_active_leases(status);
        let spec = effective_policy.assemble_system_spec_with_session(
            workspace,
            live_leases,
            current_epoch_s(),
            override_grant,
            session_grant,
        );
        Ok(AssembledSpec { spec, keys })
    }

    fn handle_status<D: CoWDriver>(backend: &mut Backend<D>) -> ControlResponse {
        let report = match backend.state.status() {
            Ok(r) => r,
            Err(e) => return map_state_err(e),
        };
        ControlResponse::ok(ControlResult::Status {
            volumes: report.volumes,
            snapshots: report.snapshots,
            branches: report.branches,
        })
    }

    fn handle_check_workspace<D: CoWDriver>(
        backend: &mut Backend<D>,
        workspace: WorkspaceReq,
        override_grant: Option<OverrideGrant>,
        session_grant: Option<SessionGrant>,
    ) -> ControlResponse {
        let status = match backend.state.status() {
            Ok(s) => s,
            Err(e) => return map_state_err(e),
        };
        if let Err(e) = backend.state.reconcile_policy() {
            return ControlResponse::err(ErrorCode::StateError, e.to_string());
        }
        let policy = match backend.state.policy() {
            Ok(p) => p,
            Err(e) => return map_state_err(e),
        };
        let assembled = match assemble_authoritative_spec(
            &policy,
            &status,
            workspace,
            override_grant,
            session_grant,
        ) {
            Ok(v) => v,
            Err((code, msg)) => return ControlResponse::err(code, msg),
        };
        let decision = admit_workspace_with_keys(&assembled.spec, &assembled.keys);
        ControlResponse::ok(ControlResult::CheckWorkspace {
            admitted: decision.admitted,
            spec_hash: decision.spec_hash,
            reasons: decision.reasons.iter().map(ToString::to_string).collect(),
        })
    }

    fn handle_init_volume<D: CoWDriver>(
        backend: &mut Backend<D>,
        name: String,
        mode: VolumeMode,
        sensitivity: Sensitivity,
        integrity: Integrity,
    ) -> ControlResponse {
        if let Err(detail) = validate_id(&name) {
            return map_policy_err(HostPolicyError::InvalidId {
                kind: "volume",
                detail,
            });
        }
        match backend
            .state
            .init_volume_with_policy(&name, mode, sensitivity, integrity)
        {
            Ok(volume) => ControlResponse::ok(ControlResult::InitVolume { volume }),
            Err(e) => map_state_err(e),
        }
    }

    fn handle_set_volume_labels<D: CoWDriver>(
        backend: &mut Backend<D>,
        name: &str,
        sensitivity: Sensitivity,
        integrity: Integrity,
    ) -> ControlResponse {
        let status = match backend.state.status() {
            Ok(s) => s,
            Err(e) => return map_state_err(e),
        };
        if !status.volumes.iter().any(|v| v.name == name) {
            return map_state_err(StateError::NotFound(format!("volume {name}")));
        }
        match backend
            .state
            .update_policy(|p| p.set_volume_labels(name, sensitivity, integrity))
        {
            Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
            Err(e) => map_state_err(e),
        }
    }

    struct BranchErr {
        code: ErrorCode,
        message: String,
        spec_hash: Option<String>,
        reasons: Vec<String>,
    }

    impl From<ApiErr> for BranchErr {
        fn from((code, message): ApiErr) -> Self {
            Self {
                code,
                message,
                spec_hash: None,
                reasons: Vec::new(),
            }
        }
    }

    impl BranchErr {
        fn into_response(self) -> ControlResponse {
            match self.spec_hash {
                Some(hash) => ControlResponse::policy_denied(self.message, hash, self.reasons),
                None => ControlResponse::err(self.code, self.message),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_and_branch<D: CoWDriver>(
        backend: &mut Backend<D>,
        role: ClientRole,
        volume: &str,
        branch_id: &str,
        intent: BranchIntent,
        workspace: &WorkspaceReq,
        override_grant: Option<OverrideGrant>,
        session_grant: Option<SessionGrant>,
    ) -> Result<(PathBuf, Vec<String>, bool), BranchErr> {
        let state_err = |e: StateError| {
            let (code, msg) = match e {
                StateError::Policy(pe) => policy_err_parts(pe),
                other => (ErrorCode::StateError, other.to_string()),
            };
            BranchErr::from((code, msg))
        };
        let status = backend.state.status().map_err(state_err)?;
        let Some(vol) = status.volumes.iter().find(|v| v.name == volume) else {
            return Err(state_err(StateError::NotFound(format!("volume {volume}"))));
        };
        let head = vol.head.clone();
        let expected_intent = branch_intent_to_mount_intent(intent);
        let has_matching_mount = workspace.mounts.iter().any(|m| {
            m.volume_id == volume
                && m.intent == expected_intent
                && m.branch_id.as_deref() == Some(branch_id)
        });
        if !has_matching_mount {
            return Err(BranchErr::from((
                ErrorCode::PolicyDenied,
                format!(
                    "workspace mounts do not match requested branch ({volume}, {branch_id}, {intent:?})"
                ),
            )));
        }

        backend
            .state
            .reconcile_policy()
            .map_err(|e| BranchErr::from((ErrorCode::StateError, e.to_string())))?;
        let policy = backend.state.policy().map_err(state_err)?;
        let assembled = assemble_authoritative_spec(
            &policy,
            &status,
            workspace.clone(),
            override_grant,
            session_grant,
        )?;
        let decision = admit_workspace_with_keys(&assembled.spec, &assembled.keys);
        if !decision.admitted {
            let reasons: Vec<String> = decision.reasons.iter().map(ToString::to_string).collect();
            let joined = reasons.join("; ");
            return Err(BranchErr {
                code: ErrorCode::PolicyDenied,
                message: format!("gatekeeper denied branch ({volume}/{branch_id}): {joined}"),
                spec_hash: Some(decision.spec_hash),
                reasons,
            });
        }

        let sens_vols = collect_sensitive_volumes_read(backend, workspace);
        let reads_untrusted = workspace_reads_untrusted(backend, workspace);
        let path = backend
            .state
            .branch_rw_with_meta(
                volume,
                &head,
                branch_id,
                intent,
                decision.workspace_untrusted,
                role == ClientRole::Planner,
            )
            .map_err(state_err)?;
        Ok((path, sens_vols, reads_untrusted))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_branch_volume<D: CoWDriver>(
        backend: &mut Backend<D>,
        role: ClientRole,
        peer_uid: u32,
        volume: &str,
        branch_id: &str,
        intent: BranchIntent,
        workspace: WorkspaceReq,
        override_grant: Option<OverrideGrant>,
        session_grant: Option<SessionGrant>,
    ) -> ControlResponse {
        match admit_and_branch(
            backend,
            role,
            volume,
            branch_id,
            intent,
            &workspace,
            override_grant,
            session_grant,
        ) {
            Ok((path, sens_vols, reads_untrusted)) => {
                if role == ClientRole::Planner {
                    record_planner_taint(backend, peer_uid, &sens_vols, reads_untrusted);
                }
                ControlResponse::ok(ControlResult::BranchVolume {
                    volume: volume.to_string(),
                    branch_id: branch_id.to_string(),
                    path: path.display().to_string(),
                })
            }
            Err(err) => err.into_response(),
        }
    }

    struct RunWorkspaceArgs {
        volume: String,
        branch_id: String,
        intent: BranchIntent,
        workspace: WorkspaceReq,
        override_grant: Option<OverrideGrant>,
        rootfs: Option<String>,
        egress_allow: Vec<EgressTarget>,
        command: Vec<String>,
        timeout_secs: Option<u64>,
    }

    fn decode_hex_secret(hex: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let bytes = Zeroizing::new(decode_hex_vec(hex)?);
        if bytes.len() > MAX_SECRET_BYTES {
            return Err(format!(
                "secret value exceeds {MAX_SECRET_BYTES} byte limit"
            ));
        }
        Ok(bytes)
    }

    fn handle_run_workspace<D: CoWDriver>(
        backend: &Mutex<Backend<D>>,
        executor: Option<&dyn WorkspaceExecutor>,
        planner_limits: &PlannerLimits,
        role: ClientRole,
        peer_uid: u32,
        mut args: RunWorkspaceArgs,
        on_chunk: &dyn Fn(&str),
    ) -> ControlResponse {
        if role == ClientRole::Planner {
            if args.intent == BranchIntent::Maint {
                return ControlResponse::err(
                    ErrorCode::Unauthorized,
                    "planner cannot acquire exclusive maintenance leases",
                );
            }
            if !args.egress_allow.is_empty() || args.rootfs.is_some() {
                return ControlResponse::err(
                    ErrorCode::Unauthorized,
                    "egress_allow and rootfs overrides require operator role",
                );
            }
            if !args.workspace.secrets.is_empty() {
                return ControlResponse::err(
                    ErrorCode::Unauthorized,
                    "planner cannot request secrets",
                );
            }
            args.workspace.integrity = Integrity::Untrusted;
        }
        if let Some(ref alias) = args.rootfs
            && validate_id(alias).is_err()
        {
            return ControlResponse::err(
                ErrorCode::PolicyDenied,
                format!("rootfs {alias:?} must be a registered alias, not a host path"),
            );
        }
        let Some(executor) = executor else {
            return ControlResponse::err(
                ErrorCode::Internal,
                "control server has no WorkspaceExecutor configured",
            );
        };
        if args.command.is_empty() {
            return ControlResponse::err(
                ErrorCode::InvalidJson,
                "RunWorkspace requires a non-empty command",
            );
        }

        let timeout = Duration::from_secs(
            args.timeout_secs
                .unwrap_or(DEFAULT_RUN_TIMEOUT_SECS)
                .clamp(1, MAX_RUN_TIMEOUT_SECS),
        );

        let branch_path = {
            let Ok(mut guard) = backend.lock() else {
                return ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
            };

            let mut worker_session = None;
            if role == ClientRole::Planner {
                if let Some(resp) = check_planner_rate_limit(&mut guard, peer_uid, planner_limits) {
                    return resp;
                }
                let mut vol_refs: Vec<&str> = args
                    .workspace
                    .mounts
                    .iter()
                    .map(|m| m.volume_id.as_str())
                    .collect();
                vol_refs.push(&args.volume);
                if let Some(resp) = check_planner_volume_scope(&guard, peer_uid, &vol_refs) {
                    return resp;
                }
                if let Some(resp) =
                    check_planner_taint_workspace(&mut guard, peer_uid, &args.workspace)
                {
                    return resp;
                }
                if let Some(resp) = check_planner_branch_cap(&mut guard, planner_limits) {
                    return resp;
                }
                worker_session = planner_worker_grant(&guard, peer_uid);
            }

            let (path, sens_vols, reads_untrusted) = match admit_and_branch(
                &mut guard,
                role,
                &args.volume,
                &args.branch_id,
                args.intent,
                &args.workspace,
                args.override_grant,
                worker_session,
            ) {
                Ok(v) => v,
                Err(err) => return err.into_response(),
            };
            if let Err(e) = guard
                .state
                .attach_branch(&args.branch_id, std::process::id())
            {
                let _ = guard.state.discard_branch(&args.branch_id);
                return map_state_err(e);
            }
            // Record planner taint BEFORE releasing the lock to prevent concurrent requests
            // from racing ahead while this workload runs.
            if role == ClientRole::Planner {
                record_planner_taint(&mut guard, peer_uid, &sens_vols, reads_untrusted);
            }
            path
        };

        let exec_req = WorkspaceExecRequest {
            volume: args.volume.clone(),
            branch_id: args.branch_id.clone(),
            branch_path,
            workspace: args.workspace,
            rootfs: args.rootfs,
            egress_allow: args.egress_allow,
            command: args.command,
            timeout,
        };
        let branch_id_for_hook = args.branch_id.clone();
        let on_vmm_pid = |vmm_pid: u32| {
            if let Ok(mut guard) = backend.lock() {
                let _ = guard.state.transfer_branch_attachment(
                    &branch_id_for_hook,
                    std::process::id(),
                    vmm_pid,
                );
            }
        };
        let exec_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            executor.execute_streaming(&exec_req, &on_vmm_pid, on_chunk)
        }));

        let Ok(mut guard) = backend.lock() else {
            return ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
        };
        let detach_res = guard.state.detach_branch(&args.branch_id);
        let outcome = match exec_res {
            Ok(Ok(out)) => {
                if let Err(e) = detach_res {
                    let _ = guard.state.discard_branch(&args.branch_id);
                    return map_state_err(e);
                }
                out
            }
            Ok(Err(err)) => {
                let _ = guard.state.discard_branch(&args.branch_id);
                let (code, msg) = err.into_error_parts();
                return ControlResponse::err(code, msg);
            }
            Err(_) => {
                let _ = guard.state.discard_branch(&args.branch_id);
                return ControlResponse::err(
                    ErrorCode::Internal,
                    "workspace executor panicked; branch detached and discarded",
                );
            }
        };

        let diff = match guard.state.diff_branch(&args.volume, &args.branch_id) {
            Ok(entries) => entries,
            Err(e) => {
                let _ = guard.state.discard_branch(&args.branch_id);
                return map_state_err(e);
            }
        };

        if args.intent == BranchIntent::Discard {
            let _ = guard.state.discard_branch(&args.branch_id);
        }

        ControlResponse::ok(ControlResult::RunWorkspace {
            volume: args.volume,
            branch_id: args.branch_id,
            exit_code: outcome.exit_code,
            output: outcome.output,
            diff,
        })
    }

    fn handle_commit_branch<D: CoWDriver>(
        backend: &mut Backend<D>,
        volume: String,
        branch_id: String,
        declassify: bool,
    ) -> ControlResponse {
        match backend
            .state
            .commit_branch_with_policy(&volume, &branch_id, declassify)
        {
            Ok((snapshot, tainted)) => ControlResponse::ok(ControlResult::CommitBranch {
                volume,
                branch_id,
                snapshot,
                tainted,
            }),
            Err(e) => map_state_err(e),
        }
    }

    fn handle_rewind_volume<D: CoWDriver>(
        backend: &mut Backend<D>,
        volume: String,
        snapshot: String,
    ) -> ControlResponse {
        match backend.state.rewind_volume_with_policy(&volume, &snapshot) {
            Ok(volume) => ControlResponse::ok(ControlResult::RewindVolume { volume }),
            Err(e) => map_state_err(e),
        }
    }

    fn map_state_err(err: StateError) -> ControlResponse {
        match err {
            StateError::Policy(pe) => map_policy_err(pe),
            other => ControlResponse::err(ErrorCode::StateError, other.to_string()),
        }
    }

    fn policy_err_parts(err: HostPolicyError) -> (ErrorCode, String) {
        let code = match err {
            HostPolicyError::Io(_) | HostPolicyError::Json(_) => ErrorCode::Internal,
            HostPolicyError::InvalidId { .. }
            | HostPolicyError::DuplicateId { .. }
            | HostPolicyError::UnknownVolume(_)
            | HostPolicyError::InvalidPubkey(_) => ErrorCode::PolicyDenied,
        };
        (code, err.to_string())
    }

    fn map_policy_err(err: HostPolicyError) -> ControlResponse {
        let (code, msg) = policy_err_parts(err);
        ControlResponse::err(code, msg)
    }

    enum ReadFrame {
        Eof,
        Line(Vec<u8>),
        TooLarge,
    }

    /// Read a single newline-delimited frame without buffering more than `max_bytes` in memory.
    fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<ReadFrame> {
        let mut buf = Vec::new();
        loop {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                return if buf.is_empty() {
                    Ok(ReadFrame::Eof)
                } else {
                    Ok(ReadFrame::Line(buf))
                };
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                if buf.len() + pos > max_bytes {
                    reader.consume(pos + 1);
                    return Ok(ReadFrame::TooLarge);
                }
                buf.extend_from_slice(&chunk[..pos]);
                reader.consume(pos + 1);
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                return Ok(ReadFrame::Line(buf));
            }
            let n = chunk.len();
            if buf.len() + n > max_bytes {
                reader.consume(n);
                return Ok(ReadFrame::TooLarge);
            }
            buf.extend_from_slice(chunk);
            reader.consume(n);
        }
    }

    struct StagingAbortGuard<'a, D: CoWDriver> {
        backend: &'a Mutex<Backend<D>>,
        staging_path: Option<PathBuf>,
    }

    impl<D: CoWDriver> StagingAbortGuard<'_, D> {
        fn disarm(&mut self) -> Option<PathBuf> {
            self.staging_path.take()
        }
    }

    impl<D: CoWDriver> Drop for StagingAbortGuard<'_, D> {
        fn drop(&mut self) {
            if let Some(path) = self.staging_path.take()
                && let Ok(guard) = self.backend.lock()
            {
                let _ = guard.state.abort_import_staging(&path);
            }
        }
    }

    fn handle_streamed_import<D: CoWDriver, R: BufRead, W: Write>(
        server: &ControlServer<D>,
        reader: &mut R,
        writer: &mut W,
        volume: String,
        max_bytes: Option<u64>,
        max_entries: Option<usize>,
    ) -> io::Result<()> {
        let (staging_path, limits) = {
            let Ok(mut guard) = server.backend.lock() else {
                let resp =
                    ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
                return write_response(writer, &resp);
            };
            let ceiling = guard.state.import_limits();
            let req_limits = TransferLimits {
                max_bytes: max_bytes.unwrap_or(ceiling.max_bytes),
                max_entries: max_entries.unwrap_or(ceiling.max_entries),
            }
            .clamp_to(ceiling);
            match guard.state.prepare_import_staging(&volume) {
                Ok(path) => (path, req_limits),
                Err(e) => {
                    let resp = map_state_err(e);
                    return write_response(writer, &resp);
                }
            }
        };

        let mut abort_guard = StagingAbortGuard {
            backend: &server.backend,
            staging_path: Some(staging_path.clone()),
        };

        let mut stager = match ImportStagingWriter::new(staging_path, limits) {
            Ok(s) => s,
            Err(e) => {
                let resp = ControlResponse::err(
                    ErrorCode::StateError,
                    format!("initialize import staging: {e}"),
                );
                return write_response(writer, &resp);
            }
        };

        write_response(writer, &ControlResponse::Ready {})?;

        loop {
            let line = match read_bounded_line(reader, MAX_REQUEST_BYTES)? {
                ReadFrame::Eof => return Ok(()),
                ReadFrame::TooLarge => {
                    let resp = ControlResponse::err(
                        ErrorCode::RequestTooLarge,
                        format!("import frame exceeds {MAX_REQUEST_BYTES} byte limit"),
                    );
                    return write_response(writer, &resp);
                }
                ReadFrame::Line(line) => line,
            };
            let frame: ImportFrame = match serde_json::from_slice(&line) {
                Ok(f) => f,
                Err(err) => {
                    let resp = ControlResponse::err(
                        ErrorCode::InvalidJson,
                        format!("invalid import frame: {err}"),
                    );
                    return write_response(writer, &resp);
                }
            };
            match frame {
                ImportFrame::Dir { path, mode } => {
                    if let Err(err) = stager.add_dir(&path, mode) {
                        let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                        return write_response(writer, &resp);
                    }
                }
                ImportFrame::FileBegin { path, mode, size } => {
                    if let Err(err) = stager.begin_file(&path, mode, size) {
                        let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                        return write_response(writer, &resp);
                    }
                }
                ImportFrame::FileChunk { data_hex } => {
                    let bytes = match decode_hex_vec(&data_hex) {
                        Ok(b) => b,
                        Err(msg) => {
                            let resp = ControlResponse::err(ErrorCode::InvalidJson, msg);
                            return write_response(writer, &resp);
                        }
                    };
                    if let Err(err) = stager.write_file_chunk(&bytes) {
                        let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                        return write_response(writer, &resp);
                    }
                }
                ImportFrame::FileEnd {} => {
                    if let Err(err) = stager.end_file() {
                        let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                        return write_response(writer, &resp);
                    }
                }
                ImportFrame::Symlink { path, target } => {
                    if let Err(err) = stager.add_symlink(&path, &target) {
                        let resp = ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                        return write_response(writer, &resp);
                    }
                }
                ImportFrame::Abort { reason } => {
                    let resp = ControlResponse::err(
                        ErrorCode::InvalidJson,
                        format!("import aborted by client: {reason}"),
                    );
                    return write_response(writer, &resp);
                }
                ImportFrame::Finish {} => {
                    let (entries, bytes) = match stager.finish() {
                        Ok(v) => v,
                        Err(err) => {
                            let resp =
                                ControlResponse::err(ErrorCode::PolicyDenied, err.to_string());
                            return write_response(writer, &resp);
                        }
                    };
                    let Some(path) = abort_guard.disarm() else {
                        let resp = ControlResponse::err(
                            ErrorCode::Internal,
                            "import staging path missing at commit",
                        );
                        return write_response(writer, &resp);
                    };
                    let Ok(mut guard) = server.backend.lock() else {
                        let resp = ControlResponse::err(
                            ErrorCode::Internal,
                            "control backend lock poisoned",
                        );
                        return write_response(writer, &resp);
                    };
                    let resp = match guard.state.commit_import_staging(&volume, &path) {
                        Ok(snapshot) => ControlResponse::ok(ControlResult::ImportVolume {
                            volume,
                            snapshot,
                            entries,
                            bytes,
                        }),
                        Err(e) => map_state_err(e),
                    };
                    return write_response(writer, &resp);
                }
            }
        }
    }

    enum ExportWalkErr {
        Io(io::Error),
        Policy(String),
    }

    impl From<io::Error> for ExportWalkErr {
        fn from(err: io::Error) -> Self {
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
            ) {
                Self::Policy(err.to_string())
            } else {
                Self::Io(err)
            }
        }
    }

    fn handle_streamed_export<D: CoWDriver, W: Write>(
        server: &ControlServer<D>,
        writer: &mut W,
        volume: String,
        snapshot: Option<String>,
    ) -> io::Result<()> {
        let (snap_id, snap_path, limits) = {
            let Ok(mut guard) = server.backend.lock() else {
                let resp =
                    ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
                return write_response(writer, &resp);
            };
            let limits = guard.state.import_limits();
            match guard
                .state
                .resolve_export_snapshot(&volume, snapshot.as_deref())
            {
                Ok((id, path)) => (id, path, limits),
                Err(e) => {
                    let resp = map_state_err(e);
                    return write_response(writer, &resp);
                }
            }
        };

        match walk_export_tree(&snap_path, limits, |ev| -> Result<(), ExportWalkErr> {
            let frame = match ev {
                ExportEvent::Dir { path, mode } => ControlResponse::ExportDir { path, mode },
                ExportEvent::FileBegin { path, mode, size } => {
                    ControlResponse::ExportFileBegin { path, mode, size }
                }
                ExportEvent::FileChunk(bytes) => ControlResponse::ExportFileChunk {
                    data_hex: encode_hex(&bytes),
                },
                ExportEvent::FileEnd => ControlResponse::ExportFileEnd {},
            };
            write_response(writer, &frame).map_err(ExportWalkErr::Io)
        }) {
            Ok((entries, bytes)) => write_response(
                writer,
                &ControlResponse::ok(ControlResult::ExportVolume {
                    volume,
                    snapshot: snap_id,
                    entries,
                    bytes,
                }),
            ),
            Err(ExportWalkErr::Policy(msg)) => {
                write_response(writer, &ControlResponse::err(ErrorCode::PolicyDenied, msg))
            }
            Err(ExportWalkErr::Io(err)) => Err(err),
        }
    }

    /// Handle a single connected Unix domain socket client under `role`.
    /// Enforces `SO_PEERCRED` peer-UID/group authorization for `role` before reading any request bytes.
    pub fn handle_unix_stream_for_role<D: CoWDriver>(
        stream: UnixStream,
        server: &ControlServer<D>,
        role: ClientRole,
    ) -> io::Result<()> {
        let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
        let mut writer = stream.try_clone()?;

        let peer_uid = match peer_cred::peer_cred(&stream) {
            Ok(cred) if server.is_peer_authorized(role, cred) => cred.uid,
            Ok(cred) => {
                let resp = ControlResponse::err(
                    ErrorCode::Unauthorized,
                    format!(
                        "peer uid {} (gid {}) is not authorized for {role:?} socket",
                        cred.uid, cred.gid
                    ),
                );
                let _ = write_response(&mut writer, &resp);
                return Ok(());
            }
            Err(err) => {
                let resp = ControlResponse::err(
                    ErrorCode::Unauthorized,
                    format!("peer credential check failed: {err}"),
                );
                let _ = write_response(&mut writer, &resp);
                return Ok(());
            }
        };

        let mut reader = BufReader::new(stream);

        loop {
            match read_bounded_line(&mut reader, MAX_REQUEST_BYTES)? {
                ReadFrame::Eof => break,
                ReadFrame::TooLarge => {
                    let resp = ControlResponse::err(
                        ErrorCode::RequestTooLarge,
                        format!("request exceeds {MAX_REQUEST_BYTES} byte limit"),
                    );
                    write_response(&mut writer, &resp)?;
                    // Fail closed: drop the connection so remaining oversized bytes are never parsed.
                    break;
                }
                ReadFrame::Line(line) => {
                    if let Ok(req) = serde_json::from_slice::<ControlRequest>(&line) {
                        match req {
                            ControlRequest::ImportVolume {
                                volume,
                                max_bytes,
                                max_entries,
                            } => {
                                if !ControlRequest::is_allowed_for(
                                    &ControlRequest::ImportVolume {
                                        volume: String::new(),
                                        max_bytes: None,
                                        max_entries: None,
                                    },
                                    role,
                                ) {
                                    write_response(
                                        &mut writer,
                                        &ControlResponse::err(
                                            ErrorCode::Unauthorized,
                                            "operation requires operator role",
                                        ),
                                    )?;
                                    continue;
                                }
                                let _ = reader.get_ref().set_read_timeout(Some(STREAM_IO_TIMEOUT));
                                let _ = writer.set_write_timeout(Some(STREAM_IO_TIMEOUT));
                                handle_streamed_import(
                                    server,
                                    &mut reader,
                                    &mut writer,
                                    volume,
                                    max_bytes,
                                    max_entries,
                                )?;
                                // End connection after a streaming import so partial/aborted streams never desync.
                                break;
                            }
                            ControlRequest::ExportVolume { volume, snapshot } => {
                                if !ControlRequest::is_allowed_for(
                                    &ControlRequest::ExportVolume {
                                        volume: String::new(),
                                        snapshot: None,
                                    },
                                    role,
                                ) {
                                    write_response(
                                        &mut writer,
                                        &ControlResponse::err(
                                            ErrorCode::Unauthorized,
                                            "operation requires operator role",
                                        ),
                                    )?;
                                    continue;
                                }
                                let _ = reader.get_ref().set_read_timeout(Some(STREAM_IO_TIMEOUT));
                                let _ = writer.set_write_timeout(Some(STREAM_IO_TIMEOUT));
                                handle_streamed_export(server, &mut writer, volume, snapshot)?;
                                break;
                            }
                            _ => {}
                        }
                    }
                    let chunk_writer = Mutex::new(&mut writer);
                    let on_chunk = |data: &str| {
                        if let Ok(mut w) = chunk_writer.lock() {
                            let frame = ControlResponse::Chunk {
                                data: data.to_string(),
                            };
                            let _ = write_response(&mut *w, &frame);
                        }
                    };
                    let resp =
                        server.handle_raw_line_as_peer_streaming(role, peer_uid, &line, &on_chunk);
                    write_response(&mut writer, &resp)?;
                }
            }
        }
        Ok(())
    }

    fn write_response<W: Write>(writer: &mut W, resp: &ControlResponse) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(resp).map_err(io::Error::other)?;
        bytes.push(b'\n');
        writer.write_all(&bytes)?;
        writer.flush()
    }

    struct ClientGuard(Arc<AtomicUsize>);
    impl Drop for ClientGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn try_acquire_client(active: &Arc<AtomicUsize>) -> Option<ClientGuard> {
        let mut cur = active.load(Ordering::Acquire);
        loop {
            if cur >= MAX_CONCURRENT_CLIENTS {
                return None;
            }
            match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(ClientGuard(Arc::clone(active))),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Bind a Unix domain socket restricted to owner-only (`0o600`) permissions.
    pub fn bind_unix_socket(path: &Path) -> io::Result<UnixListener> {
        let _ = fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(listener)
    }

    /// Serve newline-delimited JSON-RPC requests over a bound Unix domain socket listener
    /// enforcing `role` (`SO_PEERCRED` allowlist + per-role operation gating).
    pub fn serve_unix_listener_for_role<D: CoWDriver + Send + 'static>(
        listener: UnixListener,
        server: Arc<ControlServer<D>>,
        role: ClientRole,
    ) -> io::Result<()> {
        serve_unix_listener_while(listener, server, role, || false)
    }

    /// Serve newline-delimited JSON-RPC requests while `!is_shutdown()`, then drain in-flight
    /// workers for up to [`SHUTDOWN_DRAIN_TIMEOUT`] before returning.
    pub fn serve_unix_listener_while<D: CoWDriver + Send + 'static>(
        listener: UnixListener,
        server: Arc<ControlServer<D>>,
        role: ClientRole,
        is_shutdown: impl Fn() -> bool,
    ) -> io::Result<()> {
        listener.set_nonblocking(true)?;
        let active = Arc::new(AtomicUsize::new(0));
        while !is_shutdown() {
            let stream = match listener.accept() {
                Ok((s, _)) => {
                    let _ = s.set_nonblocking(false);
                    s
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                    continue;
                }
                Err(e) => {
                    eprintln!("control-api: transient accept error: {e}");
                    thread::sleep(ACCEPT_ERROR_BACKOFF);
                    continue;
                }
            };
            let Some(guard) = try_acquire_client(&active) else {
                drop(stream);
                continue;
            };
            let srv = Arc::clone(&server);
            thread::spawn(move || {
                let _guard = guard;
                let _ = handle_unix_stream_for_role(stream, &srv, role);
            });
        }
        let drain_deadline = Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
        while active.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
            thread::sleep(ACCEPT_POLL_INTERVAL);
        }
        Ok(())
    }

    fn default_timeout_for_request(req: &ControlRequest) -> Duration {
        match req {
            ControlRequest::RunWorkspace { timeout_secs, .. } => Duration::from_secs(
                timeout_secs
                    .unwrap_or(DEFAULT_RUN_TIMEOUT_SECS)
                    .saturating_add(CLIENT_TIMEOUT_SLACK_SECS)
                    .min(MAX_RUN_TIMEOUT_SECS.saturating_add(CLIENT_TIMEOUT_SLACK_SECS)),
            ),
            ControlRequest::ImagePull { .. } => Duration::from_secs(IMAGE_PULL_TIMEOUT_SECS),
            _ => SOCKET_IO_TIMEOUT,
        }
    }

    fn call_unix_inner(
        socket_path: &Path,
        req: &ControlRequest,
        timeout: Duration,
        mut on_chunk: Option<&mut dyn FnMut(&str)>,
    ) -> io::Result<ControlResponse> {
        let mut stream = UnixStream::connect(socket_path)?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
        let mut payload = serde_json::to_vec(req).map_err(io::Error::other)?;
        payload.push(b'\n');
        // If the server immediately rejected the peer (e.g., SO_PEERCRED unauthorized) and closed
        // its end before our write lands, still read its structured error response.
        if let Err(err) = stream.write_all(&payload).and_then(|()| stream.flush())
            && !matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            )
        {
            return Err(err);
        }

        let mut reader = BufReader::new(stream);
        loop {
            match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
                ReadFrame::Line(bytes) => {
                    let resp: ControlResponse =
                        serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                    match resp {
                        ControlResponse::Chunk { data } => {
                            if let Some(cb) = on_chunk.as_deref_mut() {
                                cb(&data);
                            }
                        }
                        terminal => return Ok(terminal),
                    }
                }
                ReadFrame::Eof => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "control server closed connection without response",
                    ));
                }
                ReadFrame::TooLarge => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("control response exceeds {MAX_RESPONSE_BYTES} byte limit"),
                    ));
                }
            }
        }
    }

    /// Convenience client helper for sending one typed request over a Unix socket.
    pub fn call_unix(socket_path: &Path, req: &ControlRequest) -> io::Result<ControlResponse> {
        call_unix_inner(socket_path, req, default_timeout_for_request(req), None)
    }

    /// Send one typed request over a Unix socket with an explicit read/write timeout.
    pub fn call_unix_with_timeout(
        socket_path: &Path,
        req: &ControlRequest,
        timeout: Duration,
    ) -> io::Result<ControlResponse> {
        call_unix_inner(socket_path, req, timeout, None)
    }

    /// Send one typed request and invoke `on_chunk` for each live `ControlResponse::Chunk` frame
    /// received before the terminal `Ok` or `Error` response.
    pub fn call_unix_streaming<F: FnMut(&str)>(
        socket_path: &Path,
        req: &ControlRequest,
        mut on_chunk: F,
    ) -> io::Result<ControlResponse> {
        call_unix_inner(
            socket_path,
            req,
            default_timeout_for_request(req),
            Some(&mut on_chunk),
        )
    }

    fn write_json_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
        let mut payload = serde_json::to_vec(value).map_err(io::Error::other)?;
        payload.push(b'\n');
        writer.write_all(&payload)?;
        writer.flush()
    }

    /// Perform a streaming `ImportVolume` RPC over `socket_path`.
    /// Waits for `ControlResponse::Ready {}`, calls `stream_fn` to emit `ImportFrame`s, then sends
    /// `Finish` (or `Abort` if `stream_fn` returns `Err`) and returns the server's terminal response.
    pub fn call_unix_import<F>(
        socket_path: &Path,
        volume: &str,
        max_bytes: Option<u64>,
        max_entries: Option<usize>,
        stream_fn: F,
    ) -> io::Result<ControlResponse>
    where
        F: FnOnce(&mut dyn FnMut(&ImportFrame) -> io::Result<()>) -> io::Result<()>,
    {
        let mut stream = UnixStream::connect(socket_path)?;
        let _ = stream.set_read_timeout(Some(STREAM_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(STREAM_IO_TIMEOUT));
        let req = ControlRequest::ImportVolume {
            volume: volume.to_string(),
            max_bytes,
            max_entries,
        };
        if let Err(err) = write_json_line(&mut stream, &req)
            && !matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            )
        {
            return Err(err);
        }

        let mut reader = BufReader::new(stream.try_clone()?);
        match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
            ReadFrame::Line(bytes) => {
                let resp: ControlResponse =
                    serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                match resp {
                    ControlResponse::Ready {} => {}
                    terminal => return Ok(terminal),
                }
            }
            ReadFrame::Eof => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "control server closed connection before import Ready",
                ));
            }
            ReadFrame::TooLarge => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "import Ready response too large",
                ));
            }
        }

        let mut send_err: Option<io::Error> = None;
        let stream_res = {
            let mut emit = |frame: &ImportFrame| -> io::Result<()> {
                if let Err(e) = write_json_line(&mut stream, frame) {
                    send_err = Some(io::Error::new(e.kind(), e.to_string()));
                    return Err(e);
                }
                Ok(())
            };
            stream_fn(&mut emit)
        };

        if let Err(err) = stream_res {
            if send_err.is_none() {
                let _ = write_json_line(
                    &mut stream,
                    &ImportFrame::Abort {
                        reason: err.to_string(),
                    },
                );
                let _ = read_bounded_line(&mut reader, MAX_RESPONSE_BYTES);
                return Err(err);
            }
            if let Ok(ReadFrame::Line(bytes)) = read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)
                && let Ok(resp) = serde_json::from_slice::<ControlResponse>(&bytes)
            {
                return Ok(resp);
            }
            return Err(err);
        }

        if let Err(err) = write_json_line(&mut stream, &ImportFrame::Finish {})
            && !matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            )
        {
            return Err(err);
        }

        match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
            ReadFrame::Line(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
            ReadFrame::Eof => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "control server closed connection without import result",
            )),
            ReadFrame::TooLarge => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "import terminal response too large",
            )),
        }
    }

    /// Perform a streaming `ExportVolume` RPC over `socket_path`, invoking `on_frame` for each
    /// `ExportDir`/`ExportFileBegin`/`ExportFileChunk`/`ExportFileEnd` frame before returning the
    /// terminal `Ok` or `Error` response.
    pub fn call_unix_export<F>(
        socket_path: &Path,
        volume: &str,
        snapshot: Option<&str>,
        mut on_frame: F,
    ) -> io::Result<ControlResponse>
    where
        F: FnMut(ControlResponse) -> io::Result<()>,
    {
        let mut stream = UnixStream::connect(socket_path)?;
        let _ = stream.set_read_timeout(Some(STREAM_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(STREAM_IO_TIMEOUT));
        let req = ControlRequest::ExportVolume {
            volume: volume.to_string(),
            snapshot: snapshot.map(str::to_owned),
        };
        if let Err(err) = write_json_line(&mut stream, &req)
            && !matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            )
        {
            return Err(err);
        }

        let mut reader = BufReader::new(stream);
        loop {
            match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
                ReadFrame::Line(bytes) => {
                    let resp: ControlResponse =
                        serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                    match resp {
                        ControlResponse::ExportDir { .. }
                        | ControlResponse::ExportFileBegin { .. }
                        | ControlResponse::ExportFileChunk { .. }
                        | ControlResponse::ExportFileEnd {} => {
                            on_frame(resp)?;
                        }
                        terminal => return Ok(terminal),
                    }
                }
                ReadFrame::Eof => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "control server closed connection without export result",
                    ));
                }
                ReadFrame::TooLarge => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "export response frame too large",
                    ));
                }
            }
        }
    }
}
