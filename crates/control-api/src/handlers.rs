//! Control API server state, request dispatch, and storage/policy handlers.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alembic_gatekeeper::persist::decode_hex_vec;
use alembic_gatekeeper::{
    EgressClass, HostPolicyError, Integrity, OverrideGrant, SecretSpec, Sensitivity, SessionGrant,
    WorkspaceReq, admit_workspace_with_keys, validate_id,
};
use state_btrfs::{BranchIntent, BranchOpts, CoWDriver, StateError, StateManager, VolumeMode};
use zeroize::Zeroizing;

use crate::peer_cred;
use crate::session::{
    ApiErr, Backend, PlannerLimits, SessionKey, assemble_authoritative_spec,
    branch_intent_to_mount_intent, check_planner_branch_cap, check_planner_branch_owner,
    check_planner_rate_limit, check_planner_session_expiry, check_planner_taint_volume_read,
    check_planner_taint_workspace, check_planner_volume_scope, collect_sensitive_volumes_read,
    current_epoch_s, is_volume_sensitive, is_volume_untrusted, planner_worker_grant,
    record_planner_taint, workspace_reads_untrusted,
};
use crate::wire::{
    AgentSessionExecutor, ClientRole, ControlRequest, ControlResponse, ControlResult,
    DEFAULT_RUN_TIMEOUT_SECS, EgressTarget, ErrorCode, ImageManager, MAX_REQUEST_BYTES,
    MAX_RUN_TIMEOUT_SECS, MAX_SECRET_BYTES, SecretManager, WorkspaceExecRequest, WorkspaceExecutor,
};

/// Thread-safe Layer 3 Control API server backing the unified atomic `StateManager` store.
pub struct ControlServer<D: CoWDriver> {
    pub(crate) backend: Mutex<Backend<D>>,
    operator_uids: Vec<u32>,
    operator_gids: Vec<u32>,
    planner_uids: Vec<u32>,
    executor: Option<Arc<dyn WorkspaceExecutor>>,
    pub(crate) agent_executor: Option<Arc<dyn AgentSessionExecutor>>,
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
            agent_executor: None,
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

    /// Attach a server-side `AgentSessionExecutor` for `ControlRequest::StartAgentSession`.
    pub fn with_agent_executor(mut self, executor: Arc<dyn AgentSessionExecutor>) -> Self {
        self.agent_executor = Some(executor);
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
            let sess = guard
                .planner_sessions
                .entry(SessionKey::PeerUid(peer_uid))
                .or_default();
            sess.session_grant = Some(grant);
        }
    }

    /// Immediately revoke any in-memory `SessionGrant` and taint state for `peer_uid`,
    /// and signal any in-flight worker microVMs to terminate.
    pub fn revoke_planner_session(&self, peer_uid: u32) {
        if let Ok(mut guard) = self.backend.lock()
            && let Some(sess) = guard
                .planner_sessions
                .remove(&SessionKey::PeerUid(peer_uid))
        {
            sess.cancel_workers.store(true, Ordering::Release);
        }
    }

    /// Bind an ephemeral in-memory `SessionGrant` to an interactive Planner Box session ID.
    pub fn bind_agent_session(&self, grant: SessionGrant) {
        self.bind_agent_session_with_mono(grant, None);
    }

    pub(crate) fn bind_agent_session_with_mono(&self, grant: SessionGrant, mono: Option<Instant>) {
        if let Ok(mut guard) = self.backend.lock() {
            let key = SessionKey::AgentSession(grant.session_id.clone());
            let sess = guard.planner_sessions.entry(key).or_default();
            sess.session_grant = Some(grant);
            sess.expires_at_mono = mono;
        }
    }

    /// Immediately revoke an interactive Planner Box session's `SessionGrant`, taint state,
    /// and signal any in-flight worker microVMs to terminate.
    pub fn revoke_agent_session(&self, session_id: &str) {
        if let Ok(mut guard) = self.backend.lock()
            && let Some(sess) = guard
                .planner_sessions
                .remove(&SessionKey::AgentSession(session_id.to_string()))
        {
            sess.cancel_workers.store(true, Ordering::Release);
        }
    }

    /// Return `true` if `session_id` currently holds an active, unexpired in-memory `SessionGrant`.
    pub fn has_agent_session(&self, session_id: &str) -> bool {
        let now_epoch = current_epoch_s();
        let now_mono = Instant::now();
        self.backend.lock().is_ok_and(|g| {
            g.planner_sessions
                .get(&SessionKey::AgentSession(session_id.to_string()))
                .is_some_and(|s| {
                    let wall_ok = s
                        .session_grant
                        .as_ref()
                        .is_some_and(|gr| now_epoch < gr.expires_at);
                    let mono_ok = s.expires_at_mono.is_none_or(|d| now_mono < d);
                    wall_ok && mono_ok
                })
        })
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
        self.handle_request_with_session(role, &SessionKey::PeerUid(peer_uid), req, on_chunk)
    }

    pub(crate) fn handle_raw_line_with_session(
        &self,
        role: ClientRole,
        session_key: &SessionKey,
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
        self.handle_request_with_session(role, session_key, req, on_chunk)
    }

    fn handle_request_with_session(
        &self,
        role: ClientRole,
        session_key: &SessionKey,
        req: ControlRequest,
        on_chunk: &dyn Fn(&str),
    ) -> ControlResponse {
        if !req.is_allowed_for(role) {
            return ControlResponse::err(
                ErrorCode::Unauthorized,
                "operation requires operator role",
            );
        }

        if let SessionKey::AgentSession(ref sid) = *session_key
            && !self.has_agent_session(sid)
        {
            return ControlResponse::err(
                ErrorCode::Unauthorized,
                format!("agent session '{sid}' has been revoked"),
            );
        }

        if role == ClientRole::Planner {
            let Ok(guard) = self.backend.lock() else {
                return ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
            };
            if let Some(resp) = check_planner_session_expiry(&guard, session_key) {
                return resp;
            }
            drop(guard);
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

        if let ControlRequest::ImageRemove { alias } = req {
            if let Err(detail) = validate_id(&alias) {
                return map_policy_err(HostPolicyError::InvalidId {
                    kind: "image_alias",
                    detail,
                });
            }
            let Some(mgr) = self.image_manager.as_deref() else {
                return ControlResponse::err(
                    ErrorCode::Internal,
                    "server has no OCI ImageManager configured",
                );
            };
            return match mgr.remove(&alias) {
                Ok(out) => ControlResponse::ok(ControlResult::ImageRemove {
                    alias: out.alias,
                    removed: out.removed,
                    pruned_snapshots: out.pruned_snapshots,
                }),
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
                    check_planner_rate_limit(&mut guard, session_key, &self.planner_limits)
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
                session_key,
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
                check_planner_rate_limit(&mut guard, session_key, &self.planner_limits)
        {
            return resp;
        }

        match req {
            ControlRequest::RunWorkspace { .. }
            | ControlRequest::ImagePull { .. }
            | ControlRequest::ImageRemove { .. }
            | ControlRequest::ImageList {} => unreachable!(),
            ControlRequest::StartAgentSession { .. } => ControlResponse::err(
                ErrorCode::InvalidJson,
                "StartAgentSession requires a streaming Unix socket connection",
            ),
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
                let existed_in_policy = guard
                    .state
                    .policy()
                    .map(|p| p.secrets.iter().any(|s| s.id == id))
                    .unwrap_or(false);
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
                    if !existed_in_policy {
                        let _ = mgr.remove(&id);
                    }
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
                    if let Some(resp) =
                        check_planner_branch_owner(&mut guard, session_key, &branch_id)
                    {
                        return resp;
                    }
                    if let Ok(st) = guard.state.status()
                        && let Some(br) = st.branches.iter().find(|b| b.id == branch_id)
                    {
                        let vol_name = br.volume.clone();
                        if let Some(resp) =
                            check_planner_volume_scope(&guard, session_key, &[&vol_name])
                        {
                            return resp;
                        }
                        if let Some(resp) =
                            check_planner_taint_volume_read(&mut guard, session_key, &vol_name)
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
                            record_planner_taint(&mut guard, session_key, &sens_vols, untr);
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
            ControlRequest::Status {} => handle_status_for_session(&mut guard, role, session_key),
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
                    if let Some(resp) = check_planner_volume_scope(&guard, session_key, &vol_refs) {
                        return resp;
                    }
                    if let Some(resp) =
                        check_planner_taint_workspace(&mut guard, session_key, &workspace, true)
                    {
                        return resp;
                    }
                    worker_session = planner_worker_grant(&guard, session_key);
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
                    if let Some(resp) = check_planner_volume_scope(&guard, session_key, &vol_refs) {
                        return resp;
                    }
                    if let Some(resp) =
                        check_planner_taint_workspace(&mut guard, session_key, &workspace, false)
                    {
                        return resp;
                    }
                    if let Some(resp) = check_planner_branch_cap(&mut guard, &self.planner_limits) {
                        return resp;
                    }
                    worker_session = planner_worker_grant(&guard, session_key);
                }
                handle_branch_volume(
                    &mut guard,
                    session_key,
                    BranchVolumeArgs {
                        role,
                        volume: &volume,
                        branch_id: &branch_id,
                        intent,
                        workspace,
                        override_grant,
                        session_grant: worker_session,
                    },
                )
            }
            ControlRequest::DiffBranch { volume, branch_id } => {
                if role == ClientRole::Planner {
                    if let Some(resp) =
                        check_planner_branch_owner(&mut guard, session_key, &branch_id)
                    {
                        return resp;
                    }
                    if let Some(resp) = check_planner_volume_scope(&guard, session_key, &[&volume])
                    {
                        return resp;
                    }
                    if let Some(resp) =
                        check_planner_taint_volume_read(&mut guard, session_key, &volume)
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
                            record_planner_taint(&mut guard, session_key, &sens_vols, untr);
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
                if role == ClientRole::Planner {
                    if let Some(resp) =
                        check_planner_branch_owner(&mut guard, session_key, &branch_id)
                    {
                        return resp;
                    }
                    if let Ok(st) = guard.state.status()
                        && let Some(br) = st.branches.iter().find(|b| b.id == branch_id)
                    {
                        let vol_name = br.volume.clone();
                        if let Some(resp) =
                            check_planner_volume_scope(&guard, session_key, &[&vol_name])
                        {
                            return resp;
                        }
                    }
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

fn handle_status_for_session<D: CoWDriver>(
    backend: &mut Backend<D>,
    role: ClientRole,
    session_key: &SessionKey,
) -> ControlResponse {
    let mut report = match backend.state.status() {
        Ok(r) => r,
        Err(e) => return map_state_err(e),
    };
    if role == ClientRole::Planner
        && let Some(grant) = backend
            .planner_sessions
            .get(session_key)
            .and_then(|s| s.session_grant.as_ref())
    {
        let allowed: BTreeSet<&str> = grant.attached_volumes.iter().map(String::as_str).collect();
        report.volumes.retain(|v| allowed.contains(v.name.as_str()));
        report
            .snapshots
            .retain(|s| allowed.contains(s.volume.as_str()));
        report.branches.retain(|b| {
            allowed.contains(b.volume.as_str())
                && match session_key {
                    SessionKey::AgentSession(sid) => {
                        b.owner_session.as_deref() == Some(sid.as_str())
                    }
                    SessionKey::PeerUid(_) => b.created_by_planner,
                }
        });
    }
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

struct BranchVolumeArgs<'a> {
    role: ClientRole,
    volume: &'a str,
    branch_id: &'a str,
    intent: BranchIntent,
    workspace: WorkspaceReq,
    override_grant: Option<OverrideGrant>,
    session_grant: Option<SessionGrant>,
}

fn admit_and_branch<D: CoWDriver>(
    backend: &mut Backend<D>,
    args: &BranchVolumeArgs<'_>,
) -> Result<(PathBuf, Vec<String>, bool), BranchErr> {
    let state_err = |e: StateError| {
        let (code, msg) = match e {
            StateError::Policy(pe) => policy_err_parts(pe),
            other => (ErrorCode::StateError, other.to_string()),
        };
        BranchErr::from((code, msg))
    };
    let status = backend.state.status().map_err(state_err)?;
    let Some(vol) = status.volumes.iter().find(|v| v.name == args.volume) else {
        return Err(state_err(StateError::NotFound(format!(
            "volume {}",
            args.volume
        ))));
    };
    let head = vol.head.clone();
    let expected_intent = branch_intent_to_mount_intent(args.intent);
    let has_matching_mount = args.workspace.mounts.iter().any(|m| {
        m.volume_id == args.volume
            && m.intent == expected_intent
            && m.branch_id.as_deref() == Some(args.branch_id)
    });
    if !has_matching_mount {
        return Err(BranchErr::from((
            ErrorCode::PolicyDenied,
            format!(
                "workspace mounts do not match requested branch ({}, {}, {:?})",
                args.volume, args.branch_id, args.intent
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
        args.workspace.clone(),
        args.override_grant.clone(),
        args.session_grant.clone(),
    )?;
    let decision = admit_workspace_with_keys(&assembled.spec, &assembled.keys);
    if !decision.admitted {
        let reasons: Vec<String> = decision.reasons.iter().map(ToString::to_string).collect();
        let joined = reasons.join("; ");
        return Err(BranchErr {
            code: ErrorCode::PolicyDenied,
            message: format!(
                "gatekeeper denied branch ({}/{}): {joined}",
                args.volume, args.branch_id
            ),
            spec_hash: Some(decision.spec_hash),
            reasons,
        });
    }

    let sens_vols = collect_sensitive_volumes_read(backend, &args.workspace);
    let reads_untrusted = workspace_reads_untrusted(backend, &args.workspace);
    let owner_session = args.session_grant.as_ref().map(|g| g.session_id.clone());
    let path = backend
        .state
        .branch_rw_with_owner(&BranchOpts {
            volume: args.volume,
            base_snap: &head,
            branch_id: args.branch_id,
            intent: args.intent,
            tainted: decision.workspace_untrusted,
            created_by_planner: args.role == ClientRole::Planner,
            owner_session,
        })
        .map_err(state_err)?;
    Ok((path, sens_vols, reads_untrusted))
}

fn handle_branch_volume<D: CoWDriver>(
    backend: &mut Backend<D>,
    session_key: &SessionKey,
    args: BranchVolumeArgs<'_>,
) -> ControlResponse {
    match admit_and_branch(backend, &args) {
        Ok((path, sens_vols, reads_untrusted)) => {
            if args.role == ClientRole::Planner {
                record_planner_taint(backend, session_key, &sens_vols, reads_untrusted);
            }
            ControlResponse::ok(ControlResult::BranchVolume {
                volume: args.volume.to_string(),
                branch_id: args.branch_id.to_string(),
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
    session_key: &SessionKey,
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
            return ControlResponse::err(ErrorCode::Unauthorized, "planner cannot request secrets");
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

    let (branch_path, session_cancel) = {
        let Ok(mut guard) = backend.lock() else {
            return ControlResponse::err(ErrorCode::Internal, "control backend lock poisoned");
        };

        if !args.egress_allow.is_empty()
            && let EgressClass::Restricted { ref policy_id } = args.workspace.egress
            && let Ok(policy) = guard.state.policy()
            && policy
                .allowed_restricted_tainted_policies
                .iter()
                .any(|p| p == policy_id)
        {
            return ControlResponse::err(
                ErrorCode::PolicyDenied,
                format!(
                    "inline egress_allow is forbidden for opted-in restricted policy '{policy_id}' (declare targets in alembicd.json)"
                ),
            );
        }

        let mut worker_session = None;
        let mut cancel_token = None;
        if role == ClientRole::Planner {
            if let Some(resp) = check_planner_rate_limit(&mut guard, session_key, planner_limits) {
                return resp;
            }
            let mut vol_refs: Vec<&str> = args
                .workspace
                .mounts
                .iter()
                .map(|m| m.volume_id.as_str())
                .collect();
            vol_refs.push(&args.volume);
            if let Some(resp) = check_planner_volume_scope(&guard, session_key, &vol_refs) {
                return resp;
            }
            if let Some(resp) =
                check_planner_taint_workspace(&mut guard, session_key, &args.workspace, false)
            {
                return resp;
            }
            if let Some(resp) = check_planner_branch_cap(&mut guard, planner_limits) {
                return resp;
            }
            worker_session = planner_worker_grant(&guard, session_key);
            cancel_token = guard
                .planner_sessions
                .get(session_key)
                .map(|s| Arc::clone(&s.cancel_workers));
        }

        let branch_args = BranchVolumeArgs {
            role,
            volume: &args.volume,
            branch_id: &args.branch_id,
            intent: args.intent,
            workspace: args.workspace.clone(),
            override_grant: args.override_grant,
            session_grant: worker_session,
        };
        let (path, sens_vols, reads_untrusted) = match admit_and_branch(&mut guard, &branch_args) {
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
            record_planner_taint(&mut guard, session_key, &sens_vols, reads_untrusted);
        }
        (path, cancel_token)
    };

    let planner_unbound = role == ClientRole::Planner
        && backend
            .lock()
            .ok()
            .and_then(|g| {
                g.planner_sessions
                    .get(session_key)
                    .and_then(|s| s.session_grant.as_ref())
                    .map(|_| ())
            })
            .is_none();
    let exec_req = WorkspaceExecRequest {
        volume: args.volume.clone(),
        branch_id: args.branch_id.clone(),
        branch_path,
        workspace: args.workspace,
        rootfs: args.rootfs,
        egress_allow: args.egress_allow,
        command: args.command,
        timeout,
        planner_unbound,
        cancel: session_cancel,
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

pub(crate) fn map_state_err(err: StateError) -> ControlResponse {
    match err {
        StateError::Policy(pe) => map_policy_err(pe),
        other => ControlResponse::err(ErrorCode::StateError, other.to_string()),
    }
}

pub(crate) fn policy_err_parts(err: HostPolicyError) -> (ErrorCode, String) {
    let code = match err {
        HostPolicyError::Io(_) | HostPolicyError::Json(_) => ErrorCode::Internal,
        HostPolicyError::InvalidId { .. }
        | HostPolicyError::DuplicateId { .. }
        | HostPolicyError::UnknownVolume(_)
        | HostPolicyError::InvalidPubkey(_) => ErrorCode::PolicyDenied,
    };
    (code, err.to_string())
}

pub(crate) fn map_policy_err(err: HostPolicyError) -> ControlResponse {
    let (code, msg) = policy_err_parts(err);
    ControlResponse::err(code, msg)
}
