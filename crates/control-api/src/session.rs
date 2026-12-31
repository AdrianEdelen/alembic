//! Planner session scoping, bidirectional taint tracking, rate limits, and authoritative spec assembly.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alembic_gatekeeper::{
    ActiveLease, EgressClass, HostPolicy, Integrity, LeaseKind, MountIntent, OverrideGrant,
    Sensitivity, SessionGrant, SystemSpec, VolumeSpec, WorkspaceReq,
};
use state_btrfs::{BranchIntent, CoWDriver, Lease, StateManager, StatusReport};

use crate::handlers::{map_state_err, policy_err_parts};
use crate::wire::{
    ControlResponse, ErrorCode, PLANNER_MAX_ACTIVE_BRANCHES, PLANNER_RATE_LIMIT_MAX_REQS,
    PLANNER_RATE_LIMIT_WINDOW,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SessionKey {
    PeerUid(u32),
    AgentSession(String),
}

#[derive(Default)]
pub(crate) struct PlannerSession {
    pub(crate) read_sensitive: bool,
    pub(crate) read_untrusted: bool,
    pub(crate) sensitive_volumes_read: BTreeSet<String>,
    pub(crate) session_grant: Option<SessionGrant>,
    pub(crate) expires_at_mono: Option<Instant>,
    pub(crate) requests: VecDeque<Instant>,
}

pub(crate) struct PlannerLimits {
    pub(crate) max_active_branches: usize,
    pub(crate) rate_limit_max: usize,
    pub(crate) rate_limit_window: Duration,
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

pub(crate) struct Backend<D: CoWDriver> {
    pub(crate) state: StateManager<D>,
    pub(crate) planner_sessions: BTreeMap<SessionKey, PlannerSession>,
}

pub(crate) type ApiErr = (ErrorCode, String);

pub(crate) struct AssembledSpec {
    pub(crate) spec: SystemSpec,
    pub(crate) keys: Vec<[u8; 32]>,
}

pub(crate) fn current_epoch_s() -> u64 {
    // Fail closed on clock read errors so expired OverrideGrants are never treated as valid.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

pub(crate) fn branch_intent_to_mount_intent(intent: BranchIntent) -> MountIntent {
    match intent {
        BranchIntent::Commit => MountIntent::BranchCommit,
        BranchIntent::Discard => MountIntent::ForkDiscard,
        BranchIntent::Maint => MountIntent::ExclusiveMaintenance,
    }
}

pub(crate) fn live_active_leases(status: &StatusReport) -> Vec<ActiveLease> {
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

pub(crate) fn check_planner_rate_limit<D: CoWDriver>(
    backend: &mut Backend<D>,
    session_key: &SessionKey,
    limits: &PlannerLimits,
) -> Option<ControlResponse> {
    let now = Instant::now();
    let window = limits.rate_limit_window;
    let session = backend
        .planner_sessions
        .entry(session_key.clone())
        .or_default();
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

pub(crate) fn planner_worker_grant<D: CoWDriver>(
    backend: &Backend<D>,
    session_key: &SessionKey,
) -> Option<SessionGrant> {
    backend
        .planner_sessions
        .get(session_key)
        .and_then(|s| s.session_grant.clone())
        .map(|mut g| {
            g.is_worker = true;
            g
        })
}

pub(crate) fn check_planner_session_expiry<D: CoWDriver>(
    backend: &Backend<D>,
    session_key: &SessionKey,
) -> Option<ControlResponse> {
    let sess = backend.planner_sessions.get(session_key)?;
    let grant = sess.session_grant.as_ref()?;
    if current_epoch_s() >= grant.expires_at
        || sess.expires_at_mono.is_some_and(|d| Instant::now() >= d)
    {
        return Some(ControlResponse::err(
            ErrorCode::PolicyDenied,
            format!("planner session '{}' has expired", grant.session_id),
        ));
    }
    None
}

pub(crate) fn check_planner_volume_scope<D: CoWDriver>(
    backend: &Backend<D>,
    session_key: &SessionKey,
    volumes: &[&str],
) -> Option<ControlResponse> {
    if let Some(resp) = check_planner_session_expiry(backend, session_key) {
        return Some(resp);
    }
    let grant = backend
        .planner_sessions
        .get(session_key)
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

pub(crate) fn check_planner_taint_volume_read<D: CoWDriver>(
    backend: &mut Backend<D>,
    session_key: &SessionKey,
    volume: &str,
) -> Option<ControlResponse> {
    let (read_sensitive, read_untrusted, already_read) = backend
        .planner_sessions
        .get(session_key)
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

pub(crate) fn check_planner_taint_workspace<D: CoWDriver>(
    backend: &mut Backend<D>,
    session_key: &SessionKey,
    workspace: &WorkspaceReq,
    is_dry_run_check: bool,
) -> Option<ControlResponse> {
    let read_sensitive = backend
        .planner_sessions
        .get(session_key)
        .is_some_and(|s| s.read_sensitive);
    if workspace.egress != EgressClass::None && read_sensitive {
        return Some(ControlResponse::err(
            ErrorCode::PolicyDenied,
            "planner session tainted by prior sensitive read cannot request non-none egress",
        ));
    }
    let mut sens_vols: Vec<&str> = Vec::new();
    let mut untr_vols: Vec<&str> = Vec::new();
    for m in &workspace.mounts {
        if !m.intent.reads_volume() {
            continue;
        }
        if let Some(resp) = check_planner_taint_volume_read(backend, session_key, &m.volume_id) {
            return Some(resp);
        }
        if is_volume_sensitive(backend, &m.volume_id) {
            sens_vols.push(&m.volume_id);
        }
        if is_volume_untrusted(backend, &m.volume_id) {
            untr_vols.push(&m.volume_id);
        }
    }
    if !is_dry_run_check {
        // Allow single-volume offline work on an already-tainted Sensitive+Untrusted repo,
        // while blocking any cross-volume Sensitive+Untrusted mix or Sensitive+egress in one call.
        let mixed_distinct_vols = sens_vols
            .iter()
            .any(|sv| untr_vols.iter().any(|uv| uv != sv));
        let sens_with_egress = workspace.egress != EgressClass::None && !sens_vols.is_empty();
        if mixed_distinct_vols || sens_with_egress {
            return Some(ControlResponse::err(
                ErrorCode::PolicyDenied,
                "planner request cannot combine distinct Sensitive and Untrusted reads (or Sensitive with egress) in one call",
            ));
        }
    }
    None
}

pub(crate) fn check_planner_branch_cap<D: CoWDriver>(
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

pub(crate) fn is_volume_sensitive<D: CoWDriver>(backend: &mut Backend<D>, volume: &str) -> bool {
    let Ok(policy) = backend.state.policy() else {
        return true;
    };
    policy
        .volumes
        .iter()
        .find(|v| v.id == volume)
        .is_none_or(|v| v.sensitivity == Sensitivity::Sensitive)
}

pub(crate) fn is_volume_untrusted<D: CoWDriver>(backend: &mut Backend<D>, volume: &str) -> bool {
    let Ok(policy) = backend.state.policy() else {
        return true;
    };
    policy
        .volumes
        .iter()
        .find(|v| v.id == volume)
        .is_none_or(|v| v.integrity == Integrity::Untrusted)
}

pub(crate) fn collect_sensitive_volumes_read<D: CoWDriver>(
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

pub(crate) fn workspace_reads_untrusted<D: CoWDriver>(
    backend: &mut Backend<D>,
    workspace: &WorkspaceReq,
) -> bool {
    workspace.egress != EgressClass::None
        || workspace
            .mounts
            .iter()
            .any(|m| m.intent.reads_volume() && is_volume_untrusted(backend, &m.volume_id))
}

pub(crate) fn record_planner_taint<D: CoWDriver>(
    backend: &mut Backend<D>,
    session_key: &SessionKey,
    sensitive_vols: &[String],
    untrusted: bool,
) {
    if sensitive_vols.is_empty() && !untrusted {
        return;
    }
    let sess = backend
        .planner_sessions
        .entry(session_key.clone())
        .or_default();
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

pub(crate) fn check_planner_branch_owner<D: CoWDriver>(
    backend: &mut Backend<D>,
    session_key: &SessionKey,
    branch_id: &str,
) -> Option<ControlResponse> {
    let status = match backend.state.status() {
        Ok(s) => s,
        Err(e) => return Some(map_state_err(e)),
    };
    if let Some(branch) = status.branches.iter().find(|b| b.id == branch_id) {
        if !branch.created_by_planner {
            return Some(ControlResponse::err(
                ErrorCode::Unauthorized,
                format!("planner cannot diff or discard operator branch '{branch_id}'"),
            ));
        }
        if let SessionKey::AgentSession(sid) = session_key
            && branch.owner_session.as_deref() != Some(sid.as_str())
        {
            return Some(ControlResponse::err(
                ErrorCode::Unauthorized,
                format!("planner session '{sid}' does not own branch '{branch_id}'"),
            ));
        }
    }
    None
}

pub(crate) fn assemble_authoritative_spec(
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
