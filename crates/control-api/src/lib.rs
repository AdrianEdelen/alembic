//! Typed Layer 3 Control API served as newline-delimited JSON-RPC over a Unix domain socket.

pub mod peer_cred;

pub use peer_cred::{PeerCred, current_euid, peer_cred};
pub use server::{
    ClientRole, ControlRequest, ControlResponse, ControlResult, ControlServer, ErrorCode,
    MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, bind_unix_socket, call_unix, handle_unix_stream,
    handle_unix_stream_for_role, serve_unix_listener, serve_unix_listener_for_role,
};

#[forbid(unsafe_code)]
mod server {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use alembic_ab_boot::{
        BootError, BootState, BootStore, GenerationMeta, Slot, sha256_file,
        verify_generation_signature,
    };
    use alembic_gatekeeper::{
        ActiveLease, DEFAULT_POLICY_FILENAME, HostPolicy, HostPolicyError, HostPolicyStore,
        Integrity, LeaseKind, MountIntent, OverrideGrant, PipeSpec, SecretSpec, Sensitivity,
        ServiceSpec, SystemSpec, VolumeMode as GateVolumeMode, VolumeSpec, WorkspaceReq,
        admit_workspace_with_keys, validate_id,
    };
    use serde::{Deserialize, Serialize};
    use state_btrfs::{
        Branch, BranchIntent, CoWDriver, DiffEntry, Lease, Snapshot, StateError, StateManager,
        StatusReport, Volume, VolumeMode,
    };

    use crate::peer_cred;

    /// Hard cap on a single newline-delimited JSON-RPC request frame (64 KiB).
    pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
    /// Hard cap on a single response frame read by `call_unix` (4 MiB).
    pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
    const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(10);
    const MAX_CONCURRENT_CLIENTS: usize = 32;

    static SLOT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
        DiffBranch {
            volume: String,
            branch_id: String,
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
        StageUpgrade {
            generation: String,
            version: u64,
            artifact_sha256: String,
            security_version: u64,
            signature_hex: String,
            artifact_path: String,
        },
        ConfirmBoot {
            slot: Slot,
        },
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
                        | Self::DiffBranch { .. }
                        | Self::DiscardBranch { .. }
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
        BootError,
        Internal,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    pub enum ControlResult {
        Status {
            volumes: Vec<Volume>,
            snapshots: Vec<Snapshot>,
            branches: Vec<Branch>,
            boot: Option<Box<BootState>>,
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
        DiffBranch {
            volume: String,
            branch_id: String,
            entries: Vec<DiffEntry>,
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
        StageUpgrade {
            boot: Box<BootState>,
        },
        ConfirmBoot {
            boot: Box<BootState>,
        },
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
    pub enum ControlResponse {
        Ok { result: ControlResult },
        Error { code: ErrorCode, message: String },
    }

    impl ControlResponse {
        fn ok(result: ControlResult) -> Self {
            Self::Ok { result }
        }

        fn err(code: ErrorCode, message: impl Into<String>) -> Self {
            Self::Error {
                code,
                message: message.into(),
            }
        }
    }

    struct Backend<D: CoWDriver> {
        state: StateManager<D>,
        boot: BootStore,
        policy: HostPolicyStore,
        slots_root: PathBuf,
    }

    /// Thread-safe Layer 3 Control API server backing `StateManager`, `BootStore`, and `HostPolicyStore`.
    pub struct ControlServer<D: CoWDriver> {
        backend: Mutex<Backend<D>>,
        boot_verifying_key: [u8; 32],
        operator_uids: Vec<u32>,
        planner_uids: Vec<u32>,
    }

    impl<D: CoWDriver> ControlServer<D> {
        /// Create a server storing `host_policy.json` and `slots/` under `state.root()`,
        /// authorizing the current effective UID for both `Operator` and `Planner` roles.
        pub fn new(state: StateManager<D>, boot: BootStore, boot_verifying_key: [u8; 32]) -> Self {
            let state_root = state.root().to_path_buf();
            let policy = HostPolicyStore::new(state_root.join(DEFAULT_POLICY_FILENAME));
            let uid = peer_cred::current_euid();
            Self::with_config(
                state,
                boot,
                policy,
                state_root,
                boot_verifying_key,
                vec![uid],
                vec![uid],
            )
        }

        /// Create a server with explicit `HostPolicyStore`, `slots_root`, Ed25519 boot verifying key,
        /// and separate `SO_PEERCRED` UID allowlists for `Operator` and `Planner` sockets.
        pub fn with_config(
            state: StateManager<D>,
            boot: BootStore,
            policy: HostPolicyStore,
            slots_root: PathBuf,
            boot_verifying_key: [u8; 32],
            operator_uids: Vec<u32>,
            planner_uids: Vec<u32>,
        ) -> Self {
            Self {
                backend: Mutex::new(Backend {
                    state,
                    boot,
                    policy,
                    slots_root,
                }),
                boot_verifying_key,
                operator_uids,
                planner_uids,
            }
        }

        /// Return the list of Unix UIDs permitted for `Operator` connections.
        pub fn operator_uids(&self) -> &[u32] {
            &self.operator_uids
        }

        /// Return the list of Unix UIDs permitted for `Planner` connections.
        pub fn planner_uids(&self) -> &[u32] {
            &self.planner_uids
        }

        /// Return the list of Unix UIDs permitted for `role` over `SO_PEERCRED`.
        pub fn allowed_uids_for_role(&self, role: ClientRole) -> &[u32] {
            match role {
                ClientRole::Operator => &self.operator_uids,
                ClientRole::Planner => &self.planner_uids,
            }
        }

        /// Return the pinned Ed25519 verifying key used to authenticate A/B `StageUpgrade` metadata.
        pub fn boot_verifying_key(&self) -> &[u8; 32] {
            &self.boot_verifying_key
        }

        /// Auto-seed any volume present in `StateManager` without a `HostPolicy` entry using the
        /// strictest fail-closed default (`Sensitivity::Sensitive`, `Integrity::Untrusted`).
        pub fn reconcile_policy(&self) -> Result<usize, String> {
            let mut guard = self
                .backend
                .lock()
                .map_err(|_| "control backend lock poisoned".to_string())?;
            let status = guard.state.status().map_err(|e| e.to_string())?;
            reconcile_missing_policy_volumes(&mut guard, &status).map_err(|(_, msg)| msg)
        }

        /// Parse and dispatch one raw JSON request line as `ClientRole::Operator`.
        pub fn handle_raw_line(&self, raw: &[u8]) -> ControlResponse {
            self.handle_raw_line_as(ClientRole::Operator, raw)
        }

        /// Parse and dispatch one raw JSON request line under `role`, enforcing `MAX_REQUEST_BYTES`
        /// and strict schema validation before execution.
        pub fn handle_raw_line_as(&self, role: ClientRole, raw: &[u8]) -> ControlResponse {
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
            self.handle_request_as(role, req)
        }

        /// Execute a validated `ControlRequest` as `ClientRole::Operator`.
        pub fn handle_request(&self, req: ControlRequest) -> ControlResponse {
            self.handle_request_as(ClientRole::Operator, req)
        }

        /// Execute a validated `ControlRequest` enforcing strict `ClientRole` privilege gating.
        pub fn handle_request_as(&self, role: ClientRole, req: ControlRequest) -> ControlResponse {
            if !req.is_allowed_for(role) {
                return ControlResponse::err(
                    ErrorCode::Unauthorized,
                    "operation requires operator role",
                );
            }

            if let ControlRequest::StageUpgrade {
                generation,
                version,
                artifact_sha256,
                security_version,
                signature_hex,
                artifact_path,
            } = req
            {
                return handle_stage_upgrade(
                    &self.backend,
                    &self.boot_verifying_key,
                    StageUpgradeArgs {
                        generation,
                        version,
                        artifact_sha256,
                        security_version,
                        signature_hex,
                        artifact_path,
                    },
                );
            }

            let Ok(mut guard) = self.backend.lock() else {
                return ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
            };

            match req {
                ControlRequest::StageUpgrade { .. } => unreachable!(),
                ControlRequest::Status {} => handle_status(&mut guard),
                ControlRequest::GetHostPolicy {} => match guard.policy.load_or_default() {
                    Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                    Err(e) => map_policy_err(e),
                },
                ControlRequest::CheckWorkspace {
                    mut workspace,
                    override_grant,
                } => {
                    if role == ClientRole::Planner {
                        workspace.integrity = Integrity::Untrusted;
                    }
                    handle_check_workspace(&mut guard, workspace, override_grant)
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
                        .policy
                        .update(|p| p.allow_restricted_tainted_policy(policy_id))
                    {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_policy_err(e),
                    }
                }
                ControlRequest::RevokeRestrictedPolicy { policy_id } => {
                    if let Err(detail) = validate_id(&policy_id) {
                        return map_policy_err(HostPolicyError::InvalidId {
                            kind: "policy",
                            detail,
                        });
                    }
                    match guard.policy.update(|p| {
                        p.revoke_restricted_tainted_policy(&policy_id);
                        Ok(())
                    }) {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_policy_err(e),
                    }
                }
                ControlRequest::AddOverrideKey { pubkey_hex } => {
                    match guard
                        .policy
                        .update(|p| p.add_trusted_override_pubkey(pubkey_hex))
                    {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_policy_err(e),
                    }
                }
                ControlRequest::UpsertService { service } => {
                    match guard.policy.update(|p| p.upsert_service(service)) {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_policy_err(e),
                    }
                }
                ControlRequest::AddPipe { pipe } => {
                    match guard.policy.update(|p| p.add_pipe(pipe)) {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_policy_err(e),
                    }
                }
                ControlRequest::UpsertSecret { secret } => {
                    match guard.policy.update(|p| p.upsert_secret(secret)) {
                        Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
                        Err(e) => map_policy_err(e),
                    }
                }
                ControlRequest::BranchVolume {
                    volume,
                    branch_id,
                    intent,
                    mut workspace,
                    override_grant,
                } => {
                    if role == ClientRole::Planner {
                        workspace.integrity = Integrity::Untrusted;
                    }
                    handle_branch_volume(
                        &mut guard,
                        role,
                        &volume,
                        &branch_id,
                        intent,
                        workspace,
                        override_grant,
                    )
                }
                ControlRequest::DiffBranch { volume, branch_id } => {
                    if role == ClientRole::Planner
                        && let Some(resp) = check_planner_branch_owner(&mut guard, &branch_id)
                    {
                        return resp;
                    }
                    match guard.state.diff_branch(&volume, &branch_id) {
                        Ok(entries) => ControlResponse::ok(ControlResult::DiffBranch {
                            volume,
                            branch_id,
                            entries,
                        }),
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
                ControlRequest::ConfirmBoot { slot } => match guard.boot.confirm_boot(slot) {
                    Ok(boot) => ControlResponse::ok(ControlResult::ConfirmBoot {
                        boot: Box::new(boot),
                    }),
                    Err(e) => map_boot_err(e),
                },
            }
        }
    }

    fn current_epoch_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn state_mode_to_gate_mode(mode: VolumeMode) -> GateVolumeMode {
        match mode {
            VolumeMode::Exclusive => GateVolumeMode::Exclusive,
            VolumeMode::Branchable => GateVolumeMode::Branchable,
        }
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

    fn reconcile_missing_policy_volumes<D: CoWDriver>(
        backend: &mut Backend<D>,
        status: &StatusReport,
    ) -> Result<usize, ApiErr> {
        let current = backend.policy.load_or_default().map_err(policy_err_parts)?;
        let missing: Vec<VolumeSpec> = status
            .volumes
            .iter()
            .filter(|live_vol| !current.volumes.iter().any(|v| v.id == live_vol.name))
            .map(|live_vol| VolumeSpec {
                id: live_vol.name.clone(),
                mode: state_mode_to_gate_mode(live_vol.mode),
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Untrusted,
            })
            .collect();
        if missing.is_empty() {
            return Ok(0);
        }
        let mut added = 0usize;
        backend
            .policy
            .update(|p| {
                for spec in missing {
                    if !p.volumes.iter().any(|v| v.id == spec.id) {
                        p.upsert_volume(spec)?;
                        added += 1;
                    }
                }
                Ok(())
            })
            .map_err(policy_err_parts)?;
        Ok(added)
    }

    fn assemble_authoritative_spec(
        policy: &HostPolicy,
        status: &StatusReport,
        workspace: WorkspaceReq,
        override_grant: Option<OverrideGrant>,
    ) -> Result<AssembledSpec, ApiErr> {
        let mut effective_policy = policy.clone();
        for live_vol in &status.volumes {
            let live_mode = state_mode_to_gate_mode(live_vol.mode);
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
        let spec = effective_policy.assemble_system_spec(
            workspace,
            live_leases,
            current_epoch_s(),
            override_grant,
        );
        Ok(AssembledSpec { spec, keys })
    }

    fn handle_status<D: CoWDriver>(backend: &mut Backend<D>) -> ControlResponse {
        let report = match backend.state.status() {
            Ok(r) => r,
            Err(e) => return map_state_err(e),
        };
        let boot = if backend.boot.path().exists() {
            match backend.boot.load() {
                Ok(b) => Some(Box::new(b)),
                Err(e) => return map_boot_err(e),
            }
        } else {
            None
        };
        ControlResponse::ok(ControlResult::Status {
            volumes: report.volumes,
            snapshots: report.snapshots,
            branches: report.branches,
            boot,
        })
    }

    fn handle_check_workspace<D: CoWDriver>(
        backend: &mut Backend<D>,
        workspace: WorkspaceReq,
        override_grant: Option<OverrideGrant>,
    ) -> ControlResponse {
        let status = match backend.state.status() {
            Ok(s) => s,
            Err(e) => return map_state_err(e),
        };
        if let Err((code, msg)) = reconcile_missing_policy_volumes(backend, &status) {
            return ControlResponse::err(code, msg);
        }
        let policy = match backend.policy.load_or_default() {
            Ok(p) => p,
            Err(e) => return map_policy_err(e),
        };
        let assembled =
            match assemble_authoritative_spec(&policy, &status, workspace, override_grant) {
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
        let spec = VolumeSpec {
            id: name.clone(),
            mode: state_mode_to_gate_mode(mode),
            sensitivity,
            integrity,
        };
        // Persist HostPolicy BEFORE mutating StateManager (fail-closed ordering).
        let mut inserted = false;
        if let Err(e) = backend.policy.update(|p| {
            if !p.volumes.iter().any(|v| v.id == spec.id) {
                p.upsert_volume(spec)?;
                inserted = true;
            }
            Ok(())
        }) {
            return map_policy_err(e);
        }
        let volume = match backend.state.init_volume(&name, mode) {
            Ok(vol) => vol,
            Err(e) => {
                if inserted && !matches!(e, StateError::AlreadyExists(_)) {
                    let _ = backend.policy.update(|p| p.remove_volume(&name));
                }
                return map_state_err(e);
            }
        };
        ControlResponse::ok(ControlResult::InitVolume { volume })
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
            .policy
            .update(|p| p.set_volume_labels(name, sensitivity, integrity))
        {
            Ok(policy) => ControlResponse::ok(ControlResult::HostPolicy { policy }),
            Err(e) => map_policy_err(e),
        }
    }

    fn handle_branch_volume<D: CoWDriver>(
        backend: &mut Backend<D>,
        role: ClientRole,
        volume: &str,
        branch_id: &str,
        intent: BranchIntent,
        workspace: WorkspaceReq,
        override_grant: Option<OverrideGrant>,
    ) -> ControlResponse {
        let status = match backend.state.status() {
            Ok(s) => s,
            Err(e) => return map_state_err(e),
        };
        let Some(vol) = status.volumes.iter().find(|v| v.name == volume) else {
            return map_state_err(StateError::NotFound(format!("volume {volume}")));
        };
        let head = vol.head.clone();
        let expected_intent = branch_intent_to_mount_intent(intent);

        let has_matching_mount = workspace.mounts.iter().any(|m| {
            m.volume_id == volume
                && m.intent == expected_intent
                && m.branch_id.as_deref() == Some(branch_id)
        });
        if !has_matching_mount {
            return ControlResponse::err(
                ErrorCode::PolicyDenied,
                format!(
                    "workspace mounts do not match requested branch ({volume}, {branch_id}, {intent:?})"
                ),
            );
        }

        if let Err((code, msg)) = reconcile_missing_policy_volumes(backend, &status) {
            return ControlResponse::err(code, msg);
        }
        let policy = match backend.policy.load_or_default() {
            Ok(p) => p,
            Err(e) => return map_policy_err(e),
        };
        let assembled =
            match assemble_authoritative_spec(&policy, &status, workspace, override_grant) {
                Ok(v) => v,
                Err((code, msg)) => return ControlResponse::err(code, msg),
            };

        let decision = admit_workspace_with_keys(&assembled.spec, &assembled.keys);
        if !decision.admitted {
            let reasons = decision
                .reasons
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            return ControlResponse::err(
                ErrorCode::PolicyDenied,
                format!("gatekeeper denied branch ({volume}/{branch_id}): {reasons}"),
            );
        }

        match backend
            .state
            .branch_rw_with_intent(volume, &head, branch_id, intent)
        {
            Ok(path) => {
                if decision.workspace_untrusted
                    && let Err(e) = backend.state.set_branch_tainted(branch_id, true)
                {
                    let _ = backend.state.discard_branch(branch_id);
                    return map_state_err(e);
                }
                if let Err(e) = backend
                    .state
                    .set_branch_created_by_planner(branch_id, role == ClientRole::Planner)
                {
                    let _ = backend.state.discard_branch(branch_id);
                    return map_state_err(e);
                }
                ControlResponse::ok(ControlResult::BranchVolume {
                    volume: volume.to_string(),
                    branch_id: branch_id.to_string(),
                    path: path.display().to_string(),
                })
            }
            Err(e) => map_state_err(e),
        }
    }

    fn persist_volume_untrusted<D: CoWDriver>(
        backend: &Backend<D>,
        volume: &str,
    ) -> Result<(), HostPolicyError> {
        backend.policy.update(|p| {
            let sensitivity = p
                .volumes
                .iter()
                .find(|v| v.id == volume)
                .map(|v| v.sensitivity)
                .ok_or_else(|| HostPolicyError::UnknownVolume(volume.to_owned()))?;
            p.set_volume_labels(volume, sensitivity, Integrity::Untrusted)
        })?;
        Ok(())
    }

    fn handle_commit_branch<D: CoWDriver>(
        backend: &mut Backend<D>,
        volume: String,
        branch_id: String,
        declassify: bool,
    ) -> ControlResponse {
        let status = match backend.state.status() {
            Ok(s) => s,
            Err(e) => return map_state_err(e),
        };
        let branch_tainted = status
            .branches
            .iter()
            .find(|b| b.id == branch_id && b.volume == volume)
            .is_some_and(|b| b.tainted);

        // Fail-closed ordering: persist Integrity::Untrusted into HostPolicyStore BEFORE
        // calling state.commit_branch so a crash/ENOSPC mid-commit can never leave tainted bytes
        // on a Trusted volume.
        let tainted = if branch_tainted && !declassify {
            if let Err((code, msg)) = reconcile_missing_policy_volumes(backend, &status) {
                return ControlResponse::err(code, msg);
            }
            if let Err(e) = persist_volume_untrusted(backend, &volume) {
                return map_policy_err(e);
            }
            true
        } else {
            false
        };

        let snapshot = match backend.state.commit_branch(&volume, &branch_id) {
            Ok(snap) => snap,
            Err(e) => return map_state_err(e),
        };

        ControlResponse::ok(ControlResult::CommitBranch {
            volume,
            branch_id,
            snapshot,
            tainted,
        })
    }

    fn handle_rewind_volume<D: CoWDriver>(
        backend: &mut Backend<D>,
        volume: String,
        snapshot: String,
    ) -> ControlResponse {
        let status = match backend.state.status() {
            Ok(s) => s,
            Err(e) => return map_state_err(e),
        };
        let target_tainted = status
            .snapshots
            .iter()
            .find(|s| s.id == snapshot && s.volume == volume)
            .is_some_and(|s| s.tainted);

        // Fail-closed ordering: mark volume Untrusted in HostPolicyStore BEFORE rewinding HEAD
        // onto a tainted snapshot.
        if target_tainted {
            if let Err((code, msg)) = reconcile_missing_policy_volumes(backend, &status) {
                return ControlResponse::err(code, msg);
            }
            if let Err(e) = persist_volume_untrusted(backend, &volume) {
                return map_policy_err(e);
            }
        }

        match backend.state.rewind_volume(&volume, &snapshot) {
            Ok(volume) => ControlResponse::ok(ControlResult::RewindVolume { volume }),
            Err(e) => map_state_err(e),
        }
    }

    fn is_lowercase_sha256(s: &str) -> bool {
        s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn validate_regular_file(path: &Path) -> Result<(), (ErrorCode, String)> {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            (
                ErrorCode::BootError,
                format!("failed to inspect artifact_path {}: {e}", path.display()),
            )
        })?;
        if !meta.file_type().is_file() {
            return Err((
                ErrorCode::BootError,
                format!("artifact_path {} must be a regular file", path.display()),
            ));
        }
        Ok(())
    }

    /// Atomically install `src` into `dst` (mode `0o755`), re-verifying SHA-256 on the written
    /// temp file prior to `rename` so a concurrent TOCTOU swap of `src` can never poison `dst`.
    fn atomic_install_verified_slot(
        src: &Path,
        dst: &Path,
        expected_sha256: &str,
    ) -> Result<(), (ErrorCode, String)> {
        validate_regular_file(src)?;
        let parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| {
            (
                ErrorCode::BootError,
                format!("create slot dir {}: {e}", parent.display()),
            )
        })?;

        let seq = SLOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".gen.tmp.{}.{seq}", std::process::id()));

        let install_res = (|| -> Result<(), (ErrorCode, String)> {
            let mut reader = File::open(src).map_err(|e| {
                (
                    ErrorCode::BootError,
                    format!("open artifact {}: {e}", src.display()),
                )
            })?;
            let mut writer = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| {
                    (
                        ErrorCode::BootError,
                        format!("create temp slot file {}: {e}", tmp.display()),
                    )
                })?;
            io::copy(&mut reader, &mut writer).map_err(|e| {
                (
                    ErrorCode::BootError,
                    format!("copy artifact into {}: {e}", tmp.display()),
                )
            })?;
            writer.sync_all().map_err(|e| {
                (
                    ErrorCode::BootError,
                    format!("fsync temp slot file {}: {e}", tmp.display()),
                )
            })?;
            drop(writer);

            let actual = sha256_file(&tmp).map_err(|e| (ErrorCode::BootError, e.to_string()))?;
            if actual != expected_sha256 {
                return Err((
                    ErrorCode::BootError,
                    format!(
                        "artifact sha256 mismatch during install: expected {expected_sha256}, got {actual}"
                    ),
                ));
            }
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).map_err(|e| {
                (
                    ErrorCode::BootError,
                    format!("chmod temp slot file {}: {e}", tmp.display()),
                )
            })?;
            fs::rename(&tmp, dst).map_err(|e| {
                (
                    ErrorCode::BootError,
                    format!("rename {} -> {}: {e}", tmp.display(), dst.display()),
                )
            })?;
            Ok(())
        })();

        if let Err(err) = install_res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }

        File::open(parent).and_then(|d| d.sync_all()).map_err(|e| {
            (
                ErrorCode::BootError,
                format!("fsync slot dir {}: {e}", parent.display()),
            )
        })?;
        Ok(())
    }

    struct StageUpgradeArgs {
        generation: String,
        version: u64,
        artifact_sha256: String,
        security_version: u64,
        signature_hex: String,
        artifact_path: String,
    }

    fn handle_stage_upgrade<D: CoWDriver>(
        backend: &Mutex<Backend<D>>,
        boot_verifying_key: &[u8; 32],
        args: StageUpgradeArgs,
    ) -> ControlResponse {
        if !is_lowercase_sha256(&args.artifact_sha256) {
            return ControlResponse::err(
                ErrorCode::BootError,
                "artifact_sha256 must be 64 lowercase hex characters",
            );
        }

        let meta = GenerationMeta {
            id: args.generation,
            image_sha256: args.artifact_sha256.clone(),
            version: args.version,
            security_version: args.security_version,
            signature_hex: args.signature_hex,
        };

        // Verify Ed25519 signature BEFORE inspecting or touching disk.
        if let Err(e) = verify_generation_signature(&meta, boot_verifying_key) {
            return map_boot_err(e);
        }

        // Validate artifact_path is a regular file (no symlinks) and matches artifact_sha256
        // before acquiring the global backend lock.
        let src_path = Path::new(&args.artifact_path);
        if let Err((code, msg)) = validate_regular_file(src_path) {
            return ControlResponse::err(code, msg);
        }
        let actual = match sha256_file(src_path) {
            Ok(digest) => digest,
            Err(e) => return map_boot_err(e),
        };
        if actual != args.artifact_sha256 {
            return ControlResponse::err(
                ErrorCode::BootError,
                format!(
                    "artifact sha256 mismatch for {}: expected {}, got {actual}",
                    args.artifact_path, args.artifact_sha256
                ),
            );
        }

        let Ok(guard) = backend.lock() else {
            return ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
        };
        let current = match guard.boot.load() {
            Ok(state) => state,
            Err(e) => return map_boot_err(e),
        };

        if !current.is_well_formed() {
            return map_boot_err(BootError::MissingGeneration(current.active_slot));
        }
        if let Some(pending) = current.pending_slot {
            return map_boot_err(BootError::PendingUpdateActive(pending));
        }
        if meta.security_version < current.min_security_version {
            return map_boot_err(BootError::SecurityVersionDowngrade {
                min: current.min_security_version,
                got: meta.security_version,
            });
        }
        let current_max_version = [
            current.gen_a.as_ref().map_or(0, |g| g.version),
            current.gen_b.as_ref().map_or(0, |g| g.version),
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        if meta.version <= current_max_version {
            return ControlResponse::err(
                ErrorCode::BootError,
                format!(
                    "upgrade version {} must be greater than current max version {current_max_version}",
                    meta.version
                ),
            );
        }

        let target_slot = current.active_slot.other();
        let target_path = guard
            .slots_root
            .join("slots")
            .join(target_slot.as_str())
            .join("gen");
        if let Err((code, msg)) =
            atomic_install_verified_slot(src_path, &target_path, &args.artifact_sha256)
        {
            return ControlResponse::err(code, msg);
        }

        match guard
            .boot
            .verify_and_stage_update(meta, 1, boot_verifying_key)
        {
            Ok(next) => ControlResponse::ok(ControlResult::StageUpgrade {
                boot: Box::new(next),
            }),
            Err(e) => map_boot_err(e),
        }
    }

    fn map_state_err(err: StateError) -> ControlResponse {
        ControlResponse::err(ErrorCode::StateError, err.to_string())
    }

    fn map_boot_err(err: BootError) -> ControlResponse {
        ControlResponse::err(ErrorCode::BootError, err.to_string())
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

    /// Handle a single connected Unix domain socket client as `ClientRole::Operator`.
    pub fn handle_unix_stream<D: CoWDriver>(
        stream: UnixStream,
        server: &ControlServer<D>,
    ) -> io::Result<()> {
        handle_unix_stream_for_role(stream, server, ClientRole::Operator)
    }

    /// Handle a single connected Unix domain socket client under `role`.
    /// Enforces `SO_PEERCRED` peer-UID authorization for `role` before reading any request bytes.
    pub fn handle_unix_stream_for_role<D: CoWDriver>(
        stream: UnixStream,
        server: &ControlServer<D>,
        role: ClientRole,
    ) -> io::Result<()> {
        let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
        let mut writer = stream.try_clone()?;

        let allowed = server.allowed_uids_for_role(role);
        match peer_cred::peer_cred(&stream) {
            Ok(cred) if allowed.contains(&cred.uid) => {}
            Ok(cred) => {
                let resp = ControlResponse::err(
                    ErrorCode::Unauthorized,
                    format!(
                        "peer uid {} is not authorized for {role:?} socket",
                        cred.uid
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
        }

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
                    let resp = server.handle_raw_line_as(role, &line);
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

    /// Serve newline-delimited JSON-RPC requests as `ClientRole::Operator`.
    pub fn serve_unix_listener<D: CoWDriver + Send + 'static>(
        listener: UnixListener,
        server: Arc<ControlServer<D>>,
    ) -> io::Result<()> {
        serve_unix_listener_for_role(listener, server, ClientRole::Operator)
    }

    /// Serve newline-delimited JSON-RPC requests over a bound Unix domain socket listener
    /// enforcing `role` (`SO_PEERCRED` allowlist + per-role operation gating).
    pub fn serve_unix_listener_for_role<D: CoWDriver + Send + 'static>(
        listener: UnixListener,
        server: Arc<ControlServer<D>>,
        role: ClientRole,
    ) -> io::Result<()> {
        let active = Arc::new(AtomicUsize::new(0));
        for incoming in listener.incoming() {
            let stream = match incoming {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("control-api: transient accept error: {e}");
                    thread::sleep(Duration::from_millis(10));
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
        Ok(())
    }

    /// Convenience client helper for sending one typed request over a Unix socket.
    pub fn call_unix(socket_path: &Path, req: &ControlRequest) -> io::Result<ControlResponse> {
        let mut stream = UnixStream::connect(socket_path)?;
        let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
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
        match read_bounded_line(&mut reader, MAX_RESPONSE_BYTES)? {
            ReadFrame::Line(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
            ReadFrame::Eof => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "control server closed connection without response",
            )),
            ReadFrame::TooLarge => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("control response exceeds {MAX_RESPONSE_BYTES} byte limit"),
            )),
        }
    }
}
