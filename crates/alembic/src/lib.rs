//! Unified Layer 1 Supervisor orchestrating Gatekeeper, CoW State Manager, and zero-NIC VMM.

#![forbid(unsafe_code)]

mod assets;
pub mod daemon;
mod runner;

pub use assets::{RuntimeAssets, RuntimeAssetsConfig};
pub use runner::{EphemeralRunner, RunCapsRequest, VmmEphemeralRunner, WorkspaceRuntime};

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alembic_egress_proxy::{EgressPolicy, EgressProxyHandle, ProxyConfig, ProxyServer};
use alembic_gatekeeper::{
    ActiveLease, AdmissionDecision, EgressClass, Integrity, LeaseKind, MountIntent, SystemSpec,
    VolumeMode as GateVolumeMode, admit_workspace_with_keys,
};
use alembic_secret_broker::{
    InjectedSecretDir, RAM_DIR_PREFIX, is_ram_backed_mount, sweep_stale_ram_dirs,
};
use alembic_vmm::{
    DEFAULT_EGRESS_GUEST_LOCAL_PORT, DEFAULT_EGRESS_VSOCK_PORT, EgressVsockBridge, RunDirGuard,
    VmmError, create_private_run_dir, next_vsock_cid,
};
use state_btrfs::{
    BranchIntent, CoWDriver, DiffEntry, DiffKind, Lease, StateError, StateManager,
    VolumeMode as StateVolumeMode,
};

#[derive(Debug)]
pub enum AlembicError {
    State(StateError),
    Vmm(VmmError),
    Io(std::io::Error),
    Invalid(String),
}

impl fmt::Display for AlembicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(e) => write!(f, "state error: {e}"),
            Self::Vmm(e) => write!(f, "vmm error: {e}"),
            Self::Io(e) => write!(f, "i/o error: {e}"),
            Self::Invalid(msg) => write!(f, "invalid request: {msg}"),
        }
    }
}

impl std::error::Error for AlembicError {}
impl From<StateError> for AlembicError {
    fn from(e: StateError) -> Self {
        Self::State(e)
    }
}
impl From<VmmError> for AlembicError {
    fn from(e: VmmError) -> Self {
        Self::Vmm(e)
    }
}
impl From<std::io::Error> for AlembicError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, AlembicError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitPolicy {
    Commit,
    Discard,
}

#[derive(Debug, Clone)]
pub enum WorkspaceOutcome {
    Denied(AdmissionDecision),
    Committed {
        spec_hash: String,
        branch_id: String,
        new_snapshot: String,
        exit_code: i32,
        diff: Vec<DiffEntry>,
    },
    Discarded {
        spec_hash: String,
        branch_id: String,
        exit_code: i32,
        diff: Vec<DiffEntry>,
    },
}

fn map_branch_intent(intent: MountIntent) -> Result<BranchIntent> {
    match intent {
        MountIntent::BranchCommit => Ok(BranchIntent::Commit),
        MountIntent::ForkDiscard => Ok(BranchIntent::Discard),
        MountIntent::ExclusiveMaintenance => Ok(BranchIntent::Maint),
        other => Err(AlembicError::Invalid(format!(
            "mount intent {other:?} does not create a writable CoW branch"
        ))),
    }
}

pub fn current_epoch_s() -> u64 {
    // Fail closed on clock read errors so expired OverrideGrants are never treated as valid.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

fn volume_modes_match(gate: GateVolumeMode, live: StateVolumeMode) -> bool {
    matches!(
        (gate, live),
        (GateVolumeMode::Exclusive, StateVolumeMode::Exclusive)
            | (GateVolumeMode::Branchable, StateVolumeMode::Branchable)
    )
}

/// Authoritatively merges live `StateManager` leases and host wall-clock time into `spec`
/// so untrusted callers cannot omit active leases, spoof volume modes, or backdate override checks.
fn hydrate_authoritative_spec<D: CoWDriver>(
    state: &mut StateManager<D>,
    spec: &SystemSpec,
) -> Result<(SystemSpec, state_btrfs::StatusReport)> {
    let status = state.status()?;
    let mut checked = spec.clone();
    checked.now_epoch_s = current_epoch_s();

    let referenced_vols: BTreeSet<&str> = checked.volumes.iter().map(|v| v.id.as_str()).collect();
    for vol_spec in &checked.volumes {
        if let Some(live_vol) = status.volumes.iter().find(|v| v.name == vol_spec.id)
            && !volume_modes_match(vol_spec.mode, live_vol.mode)
        {
            return Err(AlembicError::Invalid(format!(
                "volume {:?} mode mismatch: spec declares {:?} but live state store is {:?}",
                vol_spec.id, vol_spec.mode, live_vol.mode
            )));
        }
    }

    for vol in &status.volumes {
        if !referenced_vols.contains(vol.name.as_str()) {
            continue;
        }
        let lease = match &vol.lease {
            Lease::None => None,
            Lease::Permanent(holder) => Some(ActiveLease {
                volume_id: vol.name.clone(),
                holder: holder.clone(),
                kind: LeaseKind::Permanent,
                branch_id: None,
            }),
            Lease::Maint(branch) => Some(ActiveLease {
                volume_id: vol.name.clone(),
                holder: branch.clone(),
                kind: LeaseKind::Maint,
                branch_id: Some(branch.clone()),
            }),
        };
        if let Some(l) = lease
            && !checked.active_leases.contains(&l)
        {
            checked.active_leases.push(l);
        }
    }
    for br in &status.branches {
        if br.intent == BranchIntent::Commit && referenced_vols.contains(br.volume.as_str()) {
            let l = ActiveLease {
                volume_id: br.volume.clone(),
                holder: br.id.clone(),
                kind: LeaseKind::Branch,
                branch_id: Some(br.id.clone()),
            };
            if !checked.active_leases.contains(&l) {
                checked.active_leases.push(l);
            }
        }
    }
    Ok((checked, status))
}

/// Core Layer 1 pipeline: Gatekeeper -> CoW Branch -> Isolated MicroVM -> Host Diff -> Commit/Discard.
pub fn run_gated_workspace<D: CoWDriver, R: EphemeralRunner>(
    state: &mut StateManager<D>,
    runner: &R,
    spec: &SystemSpec,
    command: &[String],
    policy: CommitPolicy,
    timeout: Duration,
) -> Result<WorkspaceOutcome> {
    let runtime = WorkspaceRuntime::default();
    run_gated_workspace_with_runtime(state, runner, spec, &runtime, command, policy, timeout)
}

/// Core Layer 1 pipeline with 1:1 host capability binding for declared `secrets` and `egress`.
pub fn run_gated_workspace_with_runtime<D: CoWDriver, R: EphemeralRunner>(
    state: &mut StateManager<D>,
    runner: &R,
    spec: &SystemSpec,
    runtime: &WorkspaceRuntime<'_>,
    command: &[String],
    policy: CommitPolicy,
    timeout: Duration,
) -> Result<WorkspaceOutcome> {
    let (checked_spec, status) = hydrate_authoritative_spec(state, spec)?;

    // 1. Verified Gatekeeper check BEFORE mutating storage, injecting secrets, or launching KVM.
    let decision = admit_workspace_with_keys(&checked_spec, &runtime.trusted_override_pubkeys);
    if !decision.admitted {
        return Ok(WorkspaceOutcome::Denied(decision));
    }

    // 2. Validate mounts, egress policy, and RAM secret injection BEFORE branching state.
    let writable_mounts: Vec<_> = checked_spec
        .workspace
        .mounts
        .iter()
        .filter(|m| m.intent.is_writable())
        .collect();
    if writable_mounts.len() != 1 {
        return Err(AlembicError::Invalid(format!(
            "workspace spec must declare exactly 1 writable mount (found {})",
            writable_mounts.len()
        )));
    }
    let mount = writable_mounts[0];

    let branch_id = mount
        .branch_id
        .clone()
        .unwrap_or_else(|| format!("ws-{}", checked_spec.workspace.id));
    let intent = map_branch_intent(mount.intent)?;

    let vol = status
        .volumes
        .iter()
        .find(|v| v.name == mount.volume_id)
        .ok_or_else(|| {
            AlembicError::Invalid(format!(
                "volume {:?} not initialized in state store",
                mount.volume_id
            ))
        })?;
    let base_head = vol.head.clone();

    let egress_policy: Option<&EgressPolicy> = match &checked_spec.workspace.egress {
        EgressClass::None => None,
        EgressClass::Restricted { policy_id } => {
            let pol = runtime.egress_policies.get(policy_id).ok_or_else(|| {
                AlembicError::Invalid(format!(
                    "restricted egress policy {policy_id:?} not found in WorkspaceRuntime"
                ))
            })?;
            if pol.policy_id != *policy_id {
                return Err(AlembicError::Invalid(format!(
                    "egress policy map key {policy_id:?} mismatches policy_id {:?}",
                    pol.policy_id
                )));
            }
            Some(pol)
        }
        EgressClass::Unrestricted => {
            return Err(AlembicError::Invalid(
                "unrestricted egress is not wired in Layer 1 runtime (fail closed)".into(),
            ));
        }
    };

    let mut injected_secrets: Option<InjectedSecretDir> =
        if checked_spec.workspace.secrets.is_empty() {
            None
        } else {
            let (vault, ram_root) = runtime.secret_vault.as_ref().ok_or_else(|| {
                AlembicError::Invalid(
                    "workspace declares secrets but WorkspaceRuntime has no secret_vault".into(),
                )
            })?;
            if !is_ram_backed_mount(ram_root) {
                return Err(AlembicError::Invalid(format!(
                    "secret RAM root {} is not a verified tmpfs/ramfs mount",
                    ram_root.display()
                )));
            }
            let _ = sweep_stale_ram_dirs(ram_root, RAM_DIR_PREFIX);
            let ram_guard = create_private_run_dir(ram_root, "alembic-sec")?;
            let ram_dir = ram_guard.path().to_path_buf();
            drop(ram_guard);
            let injected = vault
                .inject_many_into_ram_dir(
                    &ram_dir,
                    &checked_spec.workspace.id,
                    &checked_spec.workspace.secrets,
                )
                .map_err(|e| AlembicError::Invalid(format!("secret injection failed: {e}")))?;
            Some(injected)
        };

    // 3. Apply optional per-branch quota, branch CoW State Volume from current HEAD,
    //    and attach the branch to this supervisor process before launching the VM.
    if let Some(quota_bytes) = std::env::var("ALEMBIC_BRANCH_QUOTA_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&b| b > 0)
    {
        state.set_branch_quota(Some(quota_bytes));
    }
    let branch_dir =
        state.branch_rw_with_intent(&mount.volume_id, &base_head, &branch_id, intent)?;
    if checked_spec.workspace.integrity == Integrity::Untrusted
        && let Err(err) = state.set_branch_tainted(&branch_id, true)
    {
        drop(injected_secrets);
        let _ = state.discard_branch(&branch_id);
        return Err(err.into());
    }
    if let Err(err) = state.attach_branch(&branch_id, std::process::id()) {
        drop(injected_secrets);
        let _ = state.discard_branch(&branch_id);
        return Err(err.into());
    }

    // 4-6. Bind per-run egress proxy (if declared), execute microVM, wipe secrets/sockets,
    //      diff, and commit/discard — ALWAYS discard on error to avoid leaked leases.
    let exec_result = (|| -> Result<WorkspaceOutcome> {
        let mut run_dir_guard: Option<RunDirGuard> = None;
        let mut egress_proxy_handle: Option<EgressProxyHandle> = None;
        let mut preallocated_run_dir: Option<PathBuf> = None;
        let mut egress_bridge: Option<EgressVsockBridge> = None;

        if let Some(egress_pol) = egress_policy {
            let run_dir = match runner.prepare_run_dir()? {
                Some(dir) => dir,
                None => {
                    let g = create_private_run_dir(&std::env::temp_dir(), "alembic-egress-run")?;
                    let p = g.path().to_path_buf();
                    std::mem::forget(g);
                    p
                }
            };
            run_dir_guard = Some(RunDirGuard(run_dir.clone()));

            #[cfg(any(test, feature = "test-hooks"))]
            let mut proxy_cfg = {
                let mut cfg = ProxyConfig::new(egress_pol.clone());
                cfg.allow_private_ips_for_test = runtime.allow_private_ips_for_test;
                cfg
            };
            #[cfg(not(any(test, feature = "test-hooks")))]
            let mut proxy_cfg = ProxyConfig::new(egress_pol.clone());
            proxy_cfg.extra_ca_pem = runtime.extra_ca_pem.clone();
            let proxy = Arc::new(match &runtime.dns_resolver {
                Some(resolver) => ProxyServer::try_new(proxy_cfg, Arc::clone(resolver))?,
                None => ProxyServer::try_new(
                    proxy_cfg,
                    Arc::new(alembic_egress_proxy::SystemDnsResolver),
                )?,
            });

            let egress_sock = run_dir.join(format!("vsock.sock_{DEFAULT_EGRESS_VSOCK_PORT}"));
            let _ = fs::remove_file(&egress_sock);
            let listener = UnixListener::bind(&egress_sock)?;
            fs::set_permissions(&egress_sock, Permissions::from_mode(0o600))?;
            egress_proxy_handle = Some(EgressProxyHandle::spawn(listener, proxy));

            egress_bridge = Some(EgressVsockBridge {
                cid: next_vsock_cid(),
                host_vsock_port: DEFAULT_EGRESS_VSOCK_PORT,
                guest_local_port: DEFAULT_EGRESS_GUEST_LOCAL_PORT,
            });
            preallocated_run_dir = Some(run_dir);
        }

        let run_res = {
            let pid_state = std::cell::RefCell::new(&mut *state);
            let req = RunCapsRequest {
                run_dir: preallocated_run_dir.as_deref(),
                state_dir: &branch_dir,
                secrets_dir: injected_secrets.as_ref().map(InjectedSecretDir::dir),
                egress_vsock: egress_bridge.as_ref(),
                command,
                timeout,
            };
            runner.run_with_caps_in_dir_pid_hook(&req, &|vmm_pid| {
                let _ = pid_state.borrow_mut().transfer_branch_attachment(
                    &branch_id,
                    std::process::id(),
                    vmm_pid,
                );
            })
        };

        // Wipe RAM secrets, shut down egress proxy thread/FD, and remove run dir once VM exits.
        drop(injected_secrets.take());
        drop(egress_proxy_handle.take());
        drop(run_dir_guard);

        // Always detach the branch immediately after the VM stops (even on runner error),
        // before diff/commit/discard.
        let detach_res = state.detach_branch(&branch_id);
        let run_res = run_res?;
        detach_res?;

        let diff = state.diff_branch(&mount.volume_id, &branch_id)?;

        if run_res.exit_code == 0
            && policy == CommitPolicy::Commit
            && intent != BranchIntent::Discard
        {
            let new_snapshot = state.commit_branch(&mount.volume_id, &branch_id)?;
            Ok(WorkspaceOutcome::Committed {
                spec_hash: decision.spec_hash.clone(),
                branch_id: branch_id.clone(),
                new_snapshot,
                exit_code: run_res.exit_code,
                diff,
            })
        } else {
            state.discard_branch(&branch_id)?;
            Ok(WorkspaceOutcome::Discarded {
                spec_hash: decision.spec_hash.clone(),
                branch_id: branch_id.clone(),
                exit_code: run_res.exit_code,
                diff,
            })
        }
    })();

    drop(injected_secrets);
    if exec_result.is_err() {
        let _ = state.detach_branch(&branch_id);
        let _ = state.discard_branch(&branch_id);
    }
    exec_result
}

pub fn format_diff_line(entry: &DiffEntry) -> String {
    let tag = match entry.kind {
        DiffKind::Added => "A",
        DiffKind::Modified => "M",
        DiffKind::Deleted => "D",
    };
    format!("  [{tag}] {}", entry.path)
}

#[cfg(test)]
mod tests;
