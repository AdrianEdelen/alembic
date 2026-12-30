//! Unified Layer 1 Supervisor orchestrating Gatekeeper, CoW State Manager, and zero-NIC VMM.

#![forbid(unsafe_code)]

pub mod daemon;
pub mod demo;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alembic_egress_proxy::{
    DnsResolver, EgressPolicy, EgressProxyHandle, ProxyConfig, ProxyServer,
};
use alembic_gatekeeper::{
    ActiveLease, AdmissionDecision, EgressClass, Integrity, LeaseKind, MountIntent, SystemSpec,
    VolumeMode as GateVolumeMode, admit_workspace_with_keys,
};
use alembic_secret_broker::{
    InjectedSecretDir, RAM_DIR_PREFIX, SecretVault, is_ram_backed_mount, sweep_stale_ram_dirs,
};
use alembic_vmm::{
    BoxConfig, DEFAULT_BOX_CPUS, DEFAULT_BOX_MEMORY_MIB, DEFAULT_EGRESS_GUEST_LOCAL_PORT,
    DEFAULT_EGRESS_VSOCK_PORT, EgressVsockBridge, EphemeralResult, ResourceLimits, RunDirGuard,
    StateMount, VmmError, create_private_run_dir, next_vsock_cid, run_ephemeral_streaming,
};
use state_btrfs::{
    BranchIntent, CoWDriver, DiffEntry, DiffKind, Lease, StateError, StateManager,
    VolumeMode as StateVolumeMode,
};

pub use demo::{DemoReport, run_stage1_demo, wait_for_vsock_http};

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

/// Optional declarative overrides for host/guest runtime assets in `alembicd.json`.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeAssetsConfig {
    #[serde(default)]
    pub kernel: Option<PathBuf>,
    #[serde(default)]
    pub initramfs: Option<PathBuf>,
    #[serde(default)]
    pub workspace_rootfs: Option<PathBuf>,
    #[serde(default)]
    pub oci_fetcher_rootfs: Option<PathBuf>,
    #[serde(default)]
    pub cloud_hypervisor_bin: Option<PathBuf>,
    #[serde(default)]
    pub virtiofsd_bin: Option<PathBuf>,
}

/// Minimal runtime artifact paths supplied via config, env vars, or standard system locations.
#[derive(Debug, Clone)]
pub struct RuntimeAssets {
    pub kernel: PathBuf,
    pub initramfs: Option<PathBuf>,
    pub notes_svc_rootfs: PathBuf,
    pub workspace_rootfs: PathBuf,
    pub sqlite_rootfs: PathBuf,
    pub oci_fetcher_rootfs: PathBuf,
    pub cloud_hypervisor_bin: PathBuf,
    pub virtiofsd_bin: PathBuf,
}

fn first_existing(candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().map(PathBuf::from).find(|p| p.exists())
}

fn find_in_path_or_dirs(bin_name: &str, extra_paths: &[&str]) -> PathBuf {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    if let Some(found) = first_existing(extra_paths) {
        return found;
    }
    PathBuf::from(bin_name)
}

impl RuntimeAssets {
    /// Resolve runtime asset paths with precedence:
    /// `cfg` field -> `ALEMBIC_*` env var -> standard FHS / `/opt/alembic` fallback.
    pub fn resolve(cfg: Option<&RuntimeAssetsConfig>) -> Self {
        let pick_path = |cfg_val: Option<&PathBuf>, env_key: &str, candidates: &[&str]| {
            if let Some(p) = cfg_val {
                return p.clone();
            }
            if let Some(v) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
                return PathBuf::from(v);
            }
            first_existing(candidates).unwrap_or_else(|| PathBuf::from(candidates[0]))
        };
        let pick_bin = |cfg_val: Option<&PathBuf>, env_key: &str, bin: &str, extras: &[&str]| {
            if let Some(p) = cfg_val {
                return p.clone();
            }
            if let Some(v) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
                return PathBuf::from(v);
            }
            find_in_path_or_dirs(bin, extras)
        };
        let initramfs = cfg
            .and_then(|c| c.initramfs.clone())
            .or_else(|| {
                std::env::var_os("ALEMBIC_INITRAMFS")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                first_existing(&[
                    "/usr/share/alembic/guest-initramfs.cpio.gz",
                    "/usr/local/share/alembic/guest-initramfs.cpio.gz",
                    "/opt/alembic/guest-initramfs.cpio.gz",
                ])
            });

        Self {
            kernel: pick_path(
                cfg.and_then(|c| c.kernel.as_ref()),
                "ALEMBIC_KERNEL",
                &[
                    "/usr/share/alembic/bzImage",
                    "/usr/local/share/alembic/bzImage",
                    "/opt/alembic/bzImage",
                ],
            ),
            initramfs,
            notes_svc_rootfs: pick_path(
                None,
                "ALEMBIC_FFI_NOTES_SVC",
                &[
                    "/usr/share/alembic/ffi-notes-svc",
                    "/opt/alembic/ffi-notes-svc",
                ],
            ),
            workspace_rootfs: pick_path(
                cfg.and_then(|c| c.workspace_rootfs.as_ref()),
                "ALEMBIC_FFI_WORKSPACE",
                &[
                    "/usr/share/alembic/ffi-workspace-busybox",
                    "/usr/local/share/alembic/ffi-workspace-busybox",
                    "/opt/alembic/ffi-workspace-busybox",
                ],
            ),
            sqlite_rootfs: pick_path(
                None,
                "ALEMBIC_FFI_SQLITE",
                &["/usr/share/alembic/ffi-sqlite", "/opt/alembic/ffi-sqlite"],
            ),
            oci_fetcher_rootfs: pick_path(
                cfg.and_then(|c| c.oci_fetcher_rootfs.as_ref()),
                "ALEMBIC_FFI_OCI_FETCHER",
                &[
                    "/usr/share/alembic/ffi-oci-fetcher",
                    "/usr/local/share/alembic/ffi-oci-fetcher",
                    "/opt/alembic/ffi-oci-fetcher",
                ],
            ),
            cloud_hypervisor_bin: pick_bin(
                cfg.and_then(|c| c.cloud_hypervisor_bin.as_ref()),
                "ALEMBIC_CLOUD_HYPERVISOR",
                "cloud-hypervisor",
                &[
                    "/usr/bin/cloud-hypervisor",
                    "/usr/local/bin/cloud-hypervisor",
                ],
            ),
            virtiofsd_bin: pick_bin(
                cfg.and_then(|c| c.virtiofsd_bin.as_ref()),
                "ALEMBIC_VIRTIOFSD",
                "virtiofsd",
                &[
                    "/usr/libexec/virtiofsd",
                    "/usr/lib/virtiofsd",
                    "/usr/bin/virtiofsd",
                ],
            ),
        }
    }

    pub fn from_env() -> Self {
        Self::resolve(None)
    }
}

/// Narrow execution hook so unit tests can verify Gatekeeper-before-launch invariants without KVM.
pub trait EphemeralRunner {
    fn run(
        &self,
        state_dir: &Path,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult>;

    fn run_with_caps(
        &self,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult> {
        if secrets_dir.is_none() && egress_vsock.is_none() {
            self.run(state_dir, command, timeout)
        } else {
            Err(AlembicError::Invalid(
                "runner does not support secrets or egress capabilities".into(),
            ))
        }
    }

    /// Optional hook to pre-allocate a per-run directory so the supervisor can bind
    /// `<run_dir>/vsock.sock_<port>` before `boot_box` runs.
    fn prepare_run_dir(&self) -> Result<Option<PathBuf>> {
        Ok(None)
    }

    /// Execute with capabilities inside a pre-allocated `run_dir` from `prepare_run_dir`.
    fn run_with_caps_in_dir(
        &self,
        run_dir: Option<&Path>,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult> {
        let _ = run_dir;
        self.run_with_caps(state_dir, secrets_dir, egress_vsock, command, timeout)
    }
    /// Variant that notifies `on_vmm_pid` once the child microVM PID is known.
    #[allow(clippy::too_many_arguments)]
    fn run_with_caps_in_dir_pid_hook(
        &self,
        run_dir: Option<&Path>,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
        _on_vmm_pid: &dyn Fn(u32),
    ) -> Result<EphemeralResult> {
        self.run_with_caps_in_dir(
            run_dir,
            state_dir,
            secrets_dir,
            egress_vsock,
            command,
            timeout,
        )
    }
}

/// Real Cloud Hypervisor + virtiofsd runner (zero virtual NICs) with per-run unique runtime dirs.
pub struct VmmEphemeralRunner {
    pub assets: RuntimeAssets,
    pub runtime_dir: PathBuf,
    pub read_only_state: bool,
}

impl VmmEphemeralRunner {
    /// Allocates a unique `0o700` per-run directory under `self.runtime_dir`.
    pub fn allocate_run_dir(&self) -> Result<PathBuf> {
        let guard = create_private_run_dir(&self.runtime_dir, "run")?;
        let path = guard.path().to_path_buf();
        std::mem::forget(guard);
        Ok(path)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_in_dir(
        &self,
        run_dir: &Path,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
        on_vmm_pid: &dyn Fn(u32),
    ) -> Result<EphemeralResult> {
        let mut limits = ResourceLimits::default_for_box(DEFAULT_BOX_MEMORY_MIB);
        limits.strict = std::env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1");
        let cfg = BoxConfig {
            kernel: self.assets.kernel.clone(),
            initramfs: self.assets.initramfs.clone(),
            rootfs_dir: self.assets.workspace_rootfs.clone(),
            state: Some(StateMount {
                host_dir: state_dir.to_path_buf(),
                read_only: self.read_only_state,
            }),
            secrets_dir: secrets_dir.map(Path::to_path_buf),
            vsock: None,
            egress_vsock: egress_vsock.cloned(),
            planner_vsock: None,
            pty_vsock: None,
            memory_mib: DEFAULT_BOX_MEMORY_MIB,
            cpus: DEFAULT_BOX_CPUS,
            limits: Some(limits),
            runtime_dir: run_dir.to_path_buf(),
            command_override: command.to_vec(),
            cloud_hypervisor_bin: self.assets.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.assets.virtiofsd_bin.clone(),
        };
        Ok(run_ephemeral_streaming(&cfg, timeout, on_vmm_pid, |_| {})?)
    }
}

impl EphemeralRunner for VmmEphemeralRunner {
    fn run(
        &self,
        state_dir: &Path,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult> {
        self.run_with_caps(state_dir, None, None, command, timeout)
    }

    fn run_with_caps(
        &self,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult> {
        self.run_with_caps_in_dir(None, state_dir, secrets_dir, egress_vsock, command, timeout)
    }

    fn prepare_run_dir(&self) -> Result<Option<PathBuf>> {
        Ok(Some(self.allocate_run_dir()?))
    }

    fn run_with_caps_in_dir(
        &self,
        run_dir: Option<&Path>,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult> {
        self.run_with_caps_in_dir_pid_hook(
            run_dir,
            state_dir,
            secrets_dir,
            egress_vsock,
            command,
            timeout,
            &|_| {},
        )
    }

    fn run_with_caps_in_dir_pid_hook(
        &self,
        run_dir: Option<&Path>,
        state_dir: &Path,
        secrets_dir: Option<&Path>,
        egress_vsock: Option<&EgressVsockBridge>,
        command: &[String],
        timeout: Duration,
        on_vmm_pid: &dyn Fn(u32),
    ) -> Result<EphemeralResult> {
        match run_dir {
            Some(dir) => self.run_in_dir(
                dir,
                state_dir,
                secrets_dir,
                egress_vsock,
                command,
                timeout,
                on_vmm_pid,
            ),
            None => {
                let owned = self.allocate_run_dir()?;
                let _guard = RunDirGuard(owned.clone());
                self.run_in_dir(
                    &owned,
                    state_dir,
                    secrets_dir,
                    egress_vsock,
                    command,
                    timeout,
                    on_vmm_pid,
                )
            }
        }
    }
}

/// Host-side capability providers bound 1:1 to Gatekeeper-approved workspace declarations.
#[derive(Default)]
pub struct WorkspaceRuntime<'a> {
    /// Encrypted vault and verified RAM-backed root mount (e.g. `/dev/shm`).
    pub secret_vault: Option<(&'a SecretVault, PathBuf)>,
    /// L7 egress allowlist policies keyed by `policy_id`.
    pub egress_policies: BTreeMap<String, EgressPolicy>,
    /// Optional DNS resolver override for per-run `ProxyServer` (defaults to system DNS).
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    /// Optional additional trusted CA bundle (PEM) for deterministic offline TLS tests.
    pub extra_ca_pem: Option<Vec<u8>>,
    /// Test-only escape hatch allowing private/loopback upstream IPs in `ProxyServer`.
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_private_ips_for_test: bool,
    /// Out-of-band trusted Ed25519 public keys authorized to sign `OverrideGrant`s.
    pub trusted_override_pubkeys: Vec<[u8; 32]>,
}

impl fmt::Debug for WorkspaceRuntime<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("WorkspaceRuntime");
        dbg.field(
            "secret_vault",
            &self.secret_vault.as_ref().map(|(_, p)| p.as_path()),
        )
        .field(
            "egress_policies",
            &self.egress_policies.keys().collect::<Vec<_>>(),
        )
        .field(
            "dns_resolver",
            &self.dns_resolver.as_ref().map(|_| "<custom>"),
        )
        .field("extra_ca_pem_set", &self.extra_ca_pem.is_some());
        #[cfg(any(test, feature = "test-hooks"))]
        dbg.field(
            "allow_private_ips_for_test",
            &self.allow_private_ips_for_test,
        );
        dbg.field(
            "trusted_override_pubkeys_count",
            &self.trusted_override_pubkeys.len(),
        )
        .finish()
    }
}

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
///
/// Hard invariants:
/// - Authoritative host clock and live `StateManager` leases are merged before `admit_workspace`.
/// - If `admit_workspace` returns `admitted == false`, neither `state` nor `runner` is mutated.
/// - Declared `secrets` and `egress` bind 1:1 to `runtime` capabilities (fail closed otherwise).
/// - Any error after branching always discards the branch and wipes ephemeral secrets/sockets.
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
            runner.run_with_caps_in_dir_pid_hook(
                preallocated_run_dir.as_deref(),
                &branch_dir,
                injected_secrets.as_ref().map(InjectedSecretDir::dir),
                egress_bridge.as_ref(),
                command,
                timeout,
                &|vmm_pid| {
                    let _ = pid_state.borrow_mut().attach_branch(&branch_id, vmm_pid);
                },
            )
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
mod tests {
    use super::*;
    use alembic_gatekeeper::{
        Integrity, MountSpec, Sensitivity, ServiceSpec, VolumeMode as GateVolumeMode, VolumeSpec,
        WorkspaceReq,
    };
    use state_btrfs::{DirCopyDriver, VolumeMode as StateVolumeMode};
    use std::fs::DirBuilder;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::thread;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct CountingRunner {
        calls: AtomicUsize,
        write_file: Option<(&'static str, &'static str)>,
        fail_run: bool,
    }

    impl EphemeralRunner for CountingRunner {
        fn run(
            &self,
            state_dir: &Path,
            _command: &[String],
            _timeout: Duration,
        ) -> Result<EphemeralResult> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_run {
                return Err(AlembicError::Vmm(VmmError::Timeout(Duration::from_secs(1))));
            }
            if let Some((name, content)) = self.write_file {
                fs::write(state_dir.join(name), content)?;
            }
            Ok(EphemeralResult {
                exit_code: 0,
                serial_log: "mock-ok".into(),
            })
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("alembic-test-{label}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn notes_spec(ws_id: &str, branch_id: &str, egress: EgressClass) -> SystemSpec {
        SystemSpec {
            volumes: vec![VolumeSpec {
                id: "notes".into(),
                mode: GateVolumeMode::Branchable,
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            }],
            secrets: vec![],
            services: vec![ServiceSpec {
                id: "notes-svc".into(),
                integrity: Integrity::Trusted,
                has_ingress: false,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "notes".into(),
                    intent: MountIntent::Ro,
                    branch_id: None,
                }],
                secrets: vec![],
            }],
            pipes: vec![],
            active_leases: vec![],
            allowed_restricted_tainted_policies: vec![],
            workspace: WorkspaceReq {
                id: ws_id.into(),
                integrity: Integrity::Untrusted,
                egress,
                mounts: vec![MountSpec {
                    volume_id: "notes".into(),
                    intent: MountIntent::BranchCommit,
                    branch_id: Some(branch_id.into()),
                }],
                secrets: vec![],
            },
            now_epoch_s: current_epoch_s(),
            override_grant: None,
            session_grant: None,
        }
    }

    fn ledger_spec(ws_id: &str, branch_id: Option<&str>, intent: MountIntent) -> SystemSpec {
        SystemSpec {
            volumes: vec![VolumeSpec {
                id: "ledger".into(),
                mode: GateVolumeMode::Exclusive,
                sensitivity: Sensitivity::Sensitive,
                integrity: Integrity::Trusted,
            }],
            secrets: vec![],
            services: vec![ServiceSpec {
                id: "sqlite-svc".into(),
                integrity: Integrity::Trusted,
                has_ingress: false,
                egress: EgressClass::None,
                mounts: vec![],
                secrets: vec![],
            }],
            pipes: vec![],
            active_leases: vec![],
            allowed_restricted_tainted_policies: vec![],
            workspace: WorkspaceReq {
                id: ws_id.into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::None,
                mounts: vec![MountSpec {
                    volume_id: "ledger".into(),
                    intent,
                    branch_id: branch_id.map(ToOwned::to_owned),
                }],
                secrets: vec![],
            },
            now_epoch_s: current_epoch_s(),
            override_grant: None,
            session_grant: None,
        }
    }

    #[test]
    fn denied_workspace_never_branches_or_launches_vmm() {
        let root = temp_dir("deny");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("leak.txt", "bad")),
            fail_run: false,
        };
        let bad_spec = notes_spec("bad-ws", "bad-b1", EgressClass::Unrestricted);

        let out = run_gated_workspace(
            &mut state,
            &runner,
            &bad_spec,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();

        assert!(matches!(out, WorkspaceOutcome::Denied(_)));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn admitted_workspace_branches_diffs_and_commits_or_discards() {
        let root = temp_dir("admit");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        let vol = state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();
        let s0 = vol.head.clone();

        let runner_discard = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("draft.txt", "discard-me")),
            fail_run: false,
        };
        let spec_discard = notes_spec("ws-discard", "b-discard", EgressClass::None);
        let out_discard = run_gated_workspace(
            &mut state,
            &runner_discard,
            &spec_discard,
            &[],
            CommitPolicy::Discard,
            Duration::from_secs(5),
        )
        .unwrap();
        match out_discard {
            WorkspaceOutcome::Discarded { diff, .. } => {
                assert_eq!(diff.len(), 1);
                assert_eq!(diff[0].kind, DiffKind::Added);
            }
            other => panic!("expected Discarded, got {other:?}"),
        }
        assert_eq!(state.status().unwrap().volumes[0].head, s0);
        assert!(state.status().unwrap().branches.is_empty());

        let runner_commit = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("kept.txt", "hello-alembic")),
            fail_run: false,
        };
        let spec_commit = notes_spec("ws-commit", "b-commit", EgressClass::None);
        let out_commit = run_gated_workspace(
            &mut state,
            &runner_commit,
            &spec_commit,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        match out_commit {
            WorkspaceOutcome::Committed {
                new_snapshot, diff, ..
            } => {
                assert_ne!(new_snapshot, s0);
                assert_eq!(diff.len(), 1);
                let body = fs::read_to_string(state.snapshot_path(&new_snapshot).join("kept.txt"))
                    .unwrap();
                assert_eq!(body, "hello-alembic");
            }
            other => panic!("expected Committed, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runner_failure_discards_branch_and_releases_maint_lease() {
        let root = temp_dir("err-cleanup");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("ledger", StateVolumeMode::Exclusive)
            .unwrap();

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: None,
            fail_run: true,
        };
        let spec = ledger_spec(
            "ws-fail",
            Some("bm-fail"),
            MountIntent::ExclusiveMaintenance,
        );
        let res = run_gated_workspace(
            &mut state,
            &runner,
            &spec,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        );
        assert!(res.is_err());

        let status = state.status().unwrap();
        assert!(status.branches.is_empty(), "branch must not leak on error");
        assert_eq!(
            status.volumes[0].lease,
            Lease::None,
            "Maint lease must be released on runner error"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exclusive_volume_enforces_authoritative_leases_even_if_caller_omits_them() {
        let root = temp_dir("exclusive-m2");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        let vol = state
            .init_volume("ledger", StateVolumeMode::Exclusive)
            .unwrap();
        let s0 = vol.head.clone();

        state
            .acquire_permanent_lease("ledger", "sqlite-svc")
            .unwrap();

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("ledger.db", "mutated")),
            fail_run: false,
        };

        // Even with caller passing empty `active_leases`, Supervisor injects live lease and denies!
        let bad_commit = ledger_spec("ws-c", Some("bc"), MountIntent::BranchCommit);
        assert!(matches!(
            run_gated_workspace(
                &mut state,
                &runner,
                &bad_commit,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            )
            .unwrap(),
            WorkspaceOutcome::Denied(_)
        ));
        let bad_maint = ledger_spec("ws-m", Some("bm"), MountIntent::ExclusiveMaintenance);
        assert!(matches!(
            run_gated_workspace(
                &mut state,
                &runner,
                &bad_maint,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            )
            .unwrap(),
            WorkspaceOutcome::Denied(_)
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);

        // fork_discard succeeds while Permanent lease is held and leaves HEAD untouched.
        let fork_spec = ledger_spec("ws-fork", Some("bf"), MountIntent::ForkDiscard);
        assert!(matches!(
            run_gated_workspace(
                &mut state,
                &runner,
                &fork_spec,
                &[],
                CommitPolicy::Discard,
                Duration::from_secs(5),
            )
            .unwrap(),
            WorkspaceOutcome::Discarded { .. }
        ));
        assert_eq!(state.status().unwrap().volumes[0].head, s0);

        // Release Permanent lease -> exclusive_maintenance commits atomically via CAS.
        state
            .release_permanent_lease("ledger", "sqlite-svc")
            .unwrap();
        let maint_spec = ledger_spec("ws-maint", Some("bm2"), MountIntent::ExclusiveMaintenance);
        match run_gated_workspace(
            &mut state,
            &runner,
            &maint_spec,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap()
        {
            WorkspaceOutcome::Committed { new_snapshot, .. } => {
                assert_ne!(new_snapshot, s0);
                assert_eq!(state.status().unwrap().volumes[0].lease, Lease::None);
            }
            other => panic!("expected Committed, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_binding_fails_closed_before_branching_or_launching_vmm() {
        use alembic_gatekeeper::SecretSpec;

        let root = temp_dir("fail-closed-caps");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let vault_path = root.join("vault.json");
        let mut vault = SecretVault::open(&vault_path, SecretVault::generate_key()).unwrap();
        vault
            .seal("api_token", "ws-sec", b"top-secret-token")
            .unwrap();
        vault
            .seal("other_secret", "other-svc", b"foreign-secret")
            .unwrap();

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("should-not-exist.txt", "bad")),
            fail_run: false,
        };

        let mut sec_spec = notes_spec("ws-sec", "b-sec", EgressClass::None);
        sec_spec.secrets = vec![
            SecretSpec {
                id: "api_token".into(),
            },
            SecretSpec {
                id: "other_secret".into(),
            },
        ];
        sec_spec.workspace.secrets = vec!["api_token".into()];

        // 1. Missing vault fails closed before branching or launching VMM.
        let empty_rt = WorkspaceRuntime::default();
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &sec_spec,
                &empty_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());

        // 2. Non-RAM mount fails closed before branching, touching VMM, or writing secret files.
        let non_ram = [
            Path::new(env!("CARGO_MANIFEST_DIR")),
            Path::new("/sys"),
            Path::new("/proc"),
        ]
        .into_iter()
        .find(|p| p.exists() && !is_ram_backed_mount(p))
        .expect("expected at least one non-RAM mount");
        let non_ram_rt = WorkspaceRuntime {
            secret_vault: Some((&vault, non_ram.to_path_buf())),
            ..WorkspaceRuntime::default()
        };
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &sec_spec,
                &non_ram_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());

        // 3. Wrong consumer fails closed without leaving branches or secret dirs in /dev/shm.
        let shm_base = Path::new("/dev/shm");
        assert!(
            is_ram_backed_mount(shm_base),
            "/dev/shm must be RAM-backed tmpfs"
        );
        let test_shm = shm_base.join(format!(
            "alembic-test-shm-fc-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&test_shm).unwrap();
        let _shm_guard = RunDirGuard(test_shm.clone());

        let mut wrong_consumer_spec = sec_spec.clone();
        wrong_consumer_spec.workspace.secrets = vec!["other_secret".into()];
        let valid_shm_rt = WorkspaceRuntime {
            secret_vault: Some((&vault, test_shm.clone())),
            ..WorkspaceRuntime::default()
        };
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &wrong_consumer_spec,
                &valid_shm_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());
        assert!(fs::read_dir(&test_shm).unwrap().next().is_none());

        // 4. Missing egress policy fails closed BEFORE secret injection, branching, or VMM launch.
        let mut missing_egress_spec = sec_spec.clone();
        missing_egress_spec.allowed_restricted_tainted_policies = vec!["missing-pol".into()];
        missing_egress_spec.workspace.egress = EgressClass::Restricted {
            policy_id: "missing-pol".into(),
        };
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &missing_egress_spec,
                &valid_shm_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());
        assert!(fs::read_dir(&test_shm).unwrap().next().is_none());

        // 5. EgressClass::Unrestricted fails closed even if Gatekeeper admits a trusted+public spec.
        let mut unrestricted_spec = notes_spec("ws-unres", "b-unres", EgressClass::Unrestricted);
        unrestricted_spec.volumes[0].sensitivity = Sensitivity::Public;
        unrestricted_spec.workspace.integrity = Integrity::Trusted;
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &unrestricted_spec,
                &empty_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());

        // 6. Legacy runner without run_with_caps fails closed and cleans up branch + RAM secrets.
        assert!(matches!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner,
                &sec_spec,
                &valid_shm_rt,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());
        assert!(fs::read_dir(&test_shm).unwrap().next().is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_wires_secrets_and_egress_1to1_and_cleans_up_on_exit_and_error() {
        use alembic_egress_proxy::AllowedTarget;
        use alembic_gatekeeper::SecretSpec;
        use std::io::{Read, Write};
        use std::net::{IpAddr, Ipv4Addr, TcpListener};
        use std::os::unix::net::UnixStream;
        use std::sync::Mutex;

        struct CapRunner {
            base_run_dir: PathBuf,
            origin_port: u16,
            fail_run: bool,
            seen_secret_dir: Mutex<Option<PathBuf>>,
            seen_run_dir: Mutex<Option<PathBuf>>,
        }

        impl EphemeralRunner for CapRunner {
            fn run(
                &self,
                _state_dir: &Path,
                _command: &[String],
                _timeout: Duration,
            ) -> Result<EphemeralResult> {
                unreachable!("capability runner expects run_with_caps_in_dir")
            }

            fn prepare_run_dir(&self) -> Result<Option<PathBuf>> {
                let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
                let dir = self.base_run_dir.join(format!("cap-run-{seq}"));
                DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
                Ok(Some(dir))
            }

            fn run_with_caps_in_dir(
                &self,
                run_dir: Option<&Path>,
                state_dir: &Path,
                secrets_dir: Option<&Path>,
                egress_vsock: Option<&EgressVsockBridge>,
                _command: &[String],
                _timeout: Duration,
            ) -> Result<EphemeralResult> {
                let sec_dir = secrets_dir.expect("expected secrets_dir");
                let rdir = run_dir.expect("expected preallocated run_dir");
                let bridge = egress_vsock.expect("expected egress_vsock");
                *self.seen_secret_dir.lock().unwrap() = Some(sec_dir.to_path_buf());
                *self.seen_run_dir.lock().unwrap() = Some(rdir.to_path_buf());

                assert!(bridge.cid >= 3);
                assert_eq!(bridge.host_vsock_port, 3128);
                assert_eq!(bridge.guest_local_port, 3128);

                // Verify exact declared secrets (0o400) and zero undeclared secrets.
                assert_eq!(fs::read(sec_dir.join("api_token")).unwrap(), b"tok-123");
                assert_eq!(fs::read(sec_dir.join("db_pass")).unwrap(), b"pw-456");
                assert_eq!(
                    fs::metadata(sec_dir.join("api_token"))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o400
                );
                assert!(!sec_dir.join("other_secret").exists());

                // Verify 0o600 egress proxy Unix socket is bound and enforcing policy.
                let sock_path = rdir.join("vsock.sock_3128");
                assert_eq!(
                    fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
                    0o600
                );

                let http_via_sock = |host: &str| -> String {
                    let mut s = UnixStream::connect(&sock_path).unwrap();
                    let req = format!(
                        "GET http://{host}:{}/ok HTTP/1.1\r\nHost: {host}:{}\r\nConnection: close\r\n\r\n",
                        self.origin_port, self.origin_port
                    );
                    s.write_all(req.as_bytes()).unwrap();
                    let mut resp = String::new();
                    s.read_to_string(&mut resp).unwrap();
                    resp
                };
                assert!(http_via_sock("allowed.example").contains("wired-ok"));
                assert!(http_via_sock("evil.example").contains("403 Forbidden"));

                if self.fail_run {
                    return Err(AlembicError::Vmm(VmmError::Timeout(Duration::from_secs(1))));
                }
                fs::write(state_dir.join("result.txt"), "wired-commit-ok\n")?;
                Ok(EphemeralResult {
                    exit_code: 0,
                    serial_log: "ok".into(),
                })
            }
        }

        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut s in origin.incoming().flatten() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nwired-ok",
                );
            }
        });

        let root = temp_dir("wired-1to1");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let vault_path = root.join("vault.json");
        let mut vault = SecretVault::open(&vault_path, SecretVault::generate_key()).unwrap();
        vault.seal("api_token", "ws-wired", b"tok-123").unwrap();
        vault.seal("db_pass", "ws-wired", b"pw-456").unwrap();
        vault
            .seal("other_secret", "other-svc", b"never-leak")
            .unwrap();

        let test_shm = Path::new("/dev/shm").join(format!(
            "alembic-test-shm-wired-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&test_shm).unwrap();
        let _shm_guard = RunDirGuard(test_shm.clone());

        let mut egress_policies = BTreeMap::new();
        egress_policies.insert(
            "wired-pol".into(),
            EgressPolicy {
                policy_id: "wired-pol".into(),
                allowed_targets: vec![AllowedTarget {
                    host: "allowed.example".into(),
                    port: origin_port,
                    allow_connect: false,
                    force_tls: false,
                    auth_header: None,
                }],
            },
        );
        let runtime = WorkspaceRuntime {
            secret_vault: Some((&vault, test_shm.clone())),
            egress_policies,
            dns_resolver: Some(Arc::new(|_h: &str, _p: u16| {
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            })),
            extra_ca_pem: None,
            allow_private_ips_for_test: true,
            trusted_override_pubkeys: vec![],
        };

        let mut spec = notes_spec(
            "ws-wired",
            "b-wired",
            EgressClass::Restricted {
                policy_id: "wired-pol".into(),
            },
        );
        spec.secrets = vec![
            SecretSpec {
                id: "api_token".into(),
            },
            SecretSpec {
                id: "db_pass".into(),
            },
        ];
        spec.allowed_restricted_tainted_policies = vec!["wired-pol".into()];
        spec.workspace.secrets = vec!["api_token".into(), "db_pass".into()];

        // 1. Happy path: commits atomically and cleans up secrets dir + run_dir/socket.
        let runner_ok = CapRunner {
            base_run_dir: root.join("rt-ok"),
            origin_port,
            fail_run: false,
            seen_secret_dir: Mutex::new(None),
            seen_run_dir: Mutex::new(None),
        };
        let out = run_gated_workspace_with_runtime(
            &mut state,
            &runner_ok,
            &spec,
            &runtime,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        match out {
            WorkspaceOutcome::Committed { new_snapshot, .. } => {
                assert_eq!(
                    fs::read_to_string(state.snapshot_path(&new_snapshot).join("result.txt"))
                        .unwrap()
                        .trim(),
                    "wired-commit-ok"
                );
            }
            other => panic!("expected Committed, got {other:?}"),
        }
        assert!(
            !runner_ok
                .seen_secret_dir
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .exists()
        );
        assert!(
            !runner_ok
                .seen_run_dir
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .exists()
        );
        assert!(fs::read_dir(&test_shm).unwrap().next().is_none());

        // 2. Failure path: discards branch and cleans up secrets dir + run_dir/socket.
        let runner_err = CapRunner {
            base_run_dir: root.join("rt-err"),
            origin_port,
            fail_run: true,
            seen_secret_dir: Mutex::new(None),
            seen_run_dir: Mutex::new(None),
        };
        assert!(
            run_gated_workspace_with_runtime(
                &mut state,
                &runner_err,
                &spec,
                &runtime,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            )
            .is_err()
        );
        assert!(state.status().unwrap().branches.is_empty());
        assert!(
            !runner_err
                .seen_secret_dir
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .exists()
        );
        assert!(
            !runner_err
                .seen_run_dir
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .exists()
        );
        assert!(fs::read_dir(&test_shm).unwrap().next().is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unrelated_volume_leases_do_not_break_workspace_admission() {
        let root = temp_dir("unrelated-lease");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();
        let ledger = state
            .init_volume("ledger", StateVolumeMode::Exclusive)
            .unwrap();
        let other = state
            .init_volume("other", StateVolumeMode::Branchable)
            .unwrap();

        // Active leases on unrelated volumes must NOT be injected into a spec that only references `notes`.
        state
            .acquire_permanent_lease("ledger", "sqlite-svc")
            .unwrap();
        state
            .branch_rw_with_intent("other", &other.head, "other-b1", BranchIntent::Commit)
            .unwrap();
        let _ = ledger;

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("ok.txt", "isolated")),
            fail_run: false,
        };
        let spec = notes_spec("ws-notes", "b-notes", EgressClass::None);
        let out = run_gated_workspace(
            &mut state,
            &runner,
            &spec,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(
            matches!(out, WorkspaceOutcome::Committed { .. }),
            "unrelated volume leases must not trigger UnknownVolume denial: {out:?}"
        );
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mismatched_volume_mode_in_spec_is_rejected_before_branching_or_launching() {
        let root = temp_dir("mode-mismatch");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("ledger", StateVolumeMode::Exclusive)
            .unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let runner = CountingRunner {
            calls: AtomicUsize::new(0),
            write_file: Some(("spoof.txt", "bad")),
            fail_run: false,
        };

        // Claiming an Exclusive volume is Branchable must fail closed.
        let mut spoof_excl = ledger_spec("ws-spoof-excl", Some("b1"), MountIntent::BranchCommit);
        spoof_excl.volumes[0].mode = GateVolumeMode::Branchable;
        assert!(matches!(
            run_gated_workspace(
                &mut state,
                &runner,
                &spoof_excl,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));

        // Claiming a Branchable volume is Exclusive must also fail closed.
        let mut spoof_branch = notes_spec("ws-spoof-br", "b2", EgressClass::None);
        spoof_branch.volumes[0].mode = GateVolumeMode::Exclusive;
        assert!(matches!(
            run_gated_workspace(
                &mut state,
                &runner,
                &spoof_branch,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            ),
            Err(AlembicError::Invalid(_))
        ));

        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
        assert!(state.status().unwrap().branches.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn signed_override_admitted_only_with_trusted_pubkey_in_runtime() {
        use alembic_egress_proxy::AllowedTarget;
        use alembic_gatekeeper::{OverrideGrant, decode_hex_array, sign_override_grant, spec_hash};

        struct OverrideRunner {
            calls: AtomicUsize,
        }

        impl EphemeralRunner for OverrideRunner {
            fn run(
                &self,
                _state_dir: &Path,
                _command: &[String],
                _timeout: Duration,
            ) -> Result<EphemeralResult> {
                unreachable!("expects run_with_caps")
            }

            fn run_with_caps(
                &self,
                state_dir: &Path,
                _secrets_dir: Option<&Path>,
                egress_vsock: Option<&EgressVsockBridge>,
                _command: &[String],
                _timeout: Duration,
            ) -> Result<EphemeralResult> {
                assert!(egress_vsock.is_some());
                self.calls.fetch_add(1, Ordering::SeqCst);
                fs::write(state_dir.join("override.txt"), "signed-ok")?;
                Ok(EphemeralResult {
                    exit_code: 0,
                    serial_log: "ok".into(),
                })
            }
        }

        let root = temp_dir("signed-override");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let target_egress = EgressClass::Restricted {
            policy_id: "override-pol".into(),
        };
        // Untrusted + Sensitive + Restricted NOT in allowed_restricted_tainted_policies -> requires signed override.
        let mut spec = notes_spec("ws-override", "b-override", target_egress.clone());
        let signing_key = [0x77u8; 32];
        let signed = sign_override_grant(
            OverrideGrant {
                principal: "operator@alembic".into(),
                reason: "incident-triage".into(),
                spec_hash: spec_hash(&spec),
                target_egress,
                expires_at: current_epoch_s() + 3600,
                signer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
            &signing_key,
        );
        let pubkey = decode_hex_array::<32>(&signed.signer_pubkey_hex).unwrap();
        spec.override_grant = Some(signed);

        let mut egress_policies = BTreeMap::new();
        egress_policies.insert(
            "override-pol".into(),
            EgressPolicy {
                policy_id: "override-pol".into(),
                allowed_targets: vec![AllowedTarget {
                    host: "allowed.example".into(),
                    port: 443,
                    allow_connect: true,
                    force_tls: false,
                    auth_header: None,
                }],
            },
        );

        let runner = OverrideRunner {
            calls: AtomicUsize::new(0),
        };

        // 1. Without trusted_override_pubkeys, runtime fails closed (Denied).
        let untrusted_rt = WorkspaceRuntime {
            egress_policies: egress_policies.clone(),
            ..WorkspaceRuntime::default()
        };
        let denied = run_gated_workspace_with_runtime(
            &mut state,
            &runner,
            &spec,
            &untrusted_rt,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(denied, WorkspaceOutcome::Denied(_)));
        assert_eq!(runner.calls.load(Ordering::SeqCst), 0);

        // 2. With matching trusted Ed25519 pubkey, override is admitted and committed.
        let trusted_rt = WorkspaceRuntime {
            egress_policies,
            trusted_override_pubkeys: vec![pubkey],
            ..WorkspaceRuntime::default()
        };
        let admitted = run_gated_workspace_with_runtime(
            &mut state,
            &runner,
            &spec,
            &trusted_rt,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(
            matches!(admitted, WorkspaceOutcome::Committed { .. }),
            "expected Committed with trusted override pubkey, got {admitted:?}"
        );
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn workspace_attaches_branch_during_execution_and_detaches_on_success_and_error() {
        struct AttachAssertRunner {
            state_root: PathBuf,
            branch_id: &'static str,
            fail_run: bool,
        }

        impl EphemeralRunner for AttachAssertRunner {
            fn run(
                &self,
                state_dir: &Path,
                _command: &[String],
                _timeout: Duration,
            ) -> Result<EphemeralResult> {
                let mut probe = StateManager::open(&self.state_root, DirCopyDriver)?;
                let status = probe.status()?;
                let br = status
                    .branches
                    .iter()
                    .find(|b| b.id == self.branch_id)
                    .expect("branch must exist during runner execution");
                assert_eq!(br.attached_pid, Some(std::process::id()));
                assert!(matches!(
                    probe.commit_branch("notes", self.branch_id),
                    Err(StateError::BranchInUse { .. })
                ));
                assert!(matches!(
                    probe.discard_branch(self.branch_id),
                    Err(StateError::BranchInUse { .. })
                ));

                if self.fail_run {
                    return Err(AlembicError::Vmm(VmmError::Timeout(Duration::from_secs(1))));
                }
                fs::write(state_dir.join("attached.txt"), "ok")?;
                Ok(EphemeralResult {
                    exit_code: 0,
                    serial_log: "ok".into(),
                })
            }
        }

        let root = temp_dir("attach-lifecycle");
        let mut state = StateManager::open(&root, DirCopyDriver).unwrap();
        state
            .init_volume("notes", StateVolumeMode::Branchable)
            .unwrap();

        let ok_runner = AttachAssertRunner {
            state_root: root.clone(),
            branch_id: "b-att-ok",
            fail_run: false,
        };
        let ok_spec = notes_spec("ws-att-ok", "b-att-ok", EgressClass::None);
        let out = run_gated_workspace(
            &mut state,
            &ok_runner,
            &ok_spec,
            &[],
            CommitPolicy::Commit,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(out, WorkspaceOutcome::Committed { .. }));
        assert!(state.status().unwrap().branches.is_empty());

        let err_runner = AttachAssertRunner {
            state_root: root.clone(),
            branch_id: "b-att-err",
            fail_run: true,
        };
        let err_spec = notes_spec("ws-att-err", "b-att-err", EgressClass::None);
        assert!(
            run_gated_workspace(
                &mut state,
                &err_runner,
                &err_spec,
                &[],
                CommitPolicy::Commit,
                Duration::from_secs(5),
            )
            .is_err()
        );
        assert!(
            state.status().unwrap().branches.is_empty(),
            "branch must detach and discard cleanly even on runner error"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
