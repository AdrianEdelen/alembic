//! Isolated Upstream OCI Fetcher Box.
//!
//! Consumes upstream OCI images read-only behind the microVM wall with ZERO Alembic-maintained
//! `nixpkgs` and ZERO `nix-daemon` in Layer 1:
//! 1. Validates admission via host-authoritative [`HostPolicy::assemble_system_spec`] + Gatekeeper.
//! 2. Spawns a per-run host `egress-proxy` allowlisting ONLY the registry host:port.
//! 3. Branches the `Public` OCI cache volume, launches a zero-NIC Fetcher Box microVM wired over
//!    `AF_VSOCK`, and unpacks + SHA-256 verifies the image inside the microVM.
//! 4. Validates zero hostile entries (`find_hostile_entries`) after VM exit and CAS-commits the
//!    unpacked OCI rootfs into an immutable RO snapshot ready to boot with `guest-initramfs`.

#![forbid(unsafe_code)]

pub mod registry;
pub mod tar;
#[cfg(any(test, feature = "test-hooks"))]
pub mod test_registry;

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alembic_egress_proxy::{
    AllowedTarget, DnsResolver, EgressPolicy, ProxyConfig, ProxyServer, normalize_domain_host,
    serve_unix_listener_until,
};
use alembic_gatekeeper::{
    ActiveLease, AdmissionDecision, EgressClass, HostPolicy, Integrity, LeaseKind, MountIntent,
    MountSpec, Sensitivity, VolumeMode as GateVolumeMode, WorkspaceReq, admit_workspace_with_keys,
};
use alembic_vmm::{
    BoxConfig, EgressVsockBridge, EphemeralResult, ResourceLimits, StateMount, VmmError,
    run_ephemeral,
};
use sha2::{Digest, Sha256};
use state_btrfs::{
    BranchIntent, CoWDriver, Lease, StateError, StateManager, VolumeMode as StateVolumeMode,
    find_hostile_entries, read_file_no_follow,
};

pub use registry::{
    FetchOptions, FetchResult, ImageRef, OciContainerConfig, OciDescriptor, OciImageConfig,
    OciImageMeta, OciManifest, fetch_oci_image, verify_sha256_digest,
};
pub use tar::{
    DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH, DEFAULT_MAX_FILES, TarLimits, UnpackStats,
    unpack_oci_tar, unpack_oci_tar_with_limits,
};
#[cfg(any(test, feature = "test-hooks"))]
pub use tar::{TarEntry, TarEntryKind, write_ustar_archive};

const EGRESS_VSOCK_PORT: u32 = 3128;
const EGRESS_GUEST_LOCAL_PORT: u16 = 3128;
const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(60);

static RUNTIME_SEQ: AtomicU64 = AtomicU64::new(0);
static FETCHER_VSOCK_CID: AtomicU32 = AtomicU32::new(200);

fn next_fetcher_cid() -> u32 {
    let cid = FETCHER_VSOCK_CID.fetch_add(1, Ordering::Relaxed);
    if cid < 3 { 200 } else { cid }
}

/// Computes lowercase 64-character hex SHA-256 digest of `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[derive(Debug)]
pub enum OciError {
    InvalidRef(String),
    InvalidConfig(String),
    Http {
        status: u16,
        message: String,
    },
    DigestMismatch {
        artifact: String,
        expected: String,
        actual: String,
    },
    Tar(String),
    PolicyDenied(AdmissionDecision),
    HostileEntries(Vec<String>),
    FetcherBoxFailed {
        exit_code: i32,
        serial_log: String,
    },
    Io(io::Error),
    Json(serde_json::Error),
    State(StateError),
    Vmm(VmmError),
}

impl fmt::Display for OciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRef(msg) => write!(f, "invalid OCI image ref: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid OCI config: {msg}"),
            Self::Http { status, message } => write!(f, "OCI registry HTTP {status}: {message}"),
            Self::DigestMismatch {
                artifact,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 digest mismatch for {artifact}: expected {expected}, got {actual}"
            ),
            Self::Tar(msg) => write!(f, "OCI tar unpack error: {msg}"),
            Self::PolicyDenied(decision) => {
                let reasons: Vec<String> =
                    decision.reasons.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "Gatekeeper denied Fetcher Box (spec_hash={}): {}",
                    decision.spec_hash,
                    reasons.join("; ")
                )
            }
            Self::HostileEntries(entries) => write!(
                f,
                "refusing to commit OCI rootfs containing hostile entries: {}",
                entries.join(", ")
            ),
            Self::FetcherBoxFailed { exit_code, .. } => {
                write!(f, "Fetcher Box microVM failed with exit code {exit_code}")
            }
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::State(e) => write!(f, "state manager error: {e}"),
            Self::Vmm(e) => write!(f, "VMM error: {e}"),
        }
    }
}

impl std::error::Error for OciError {}

impl From<io::Error> for OciError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for OciError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

impl From<StateError> for OciError {
    fn from(e: StateError) -> Self {
        Self::State(e)
    }
}

impl From<VmmError> for OciError {
    fn from(e: VmmError) -> Self {
        Self::Vmm(e)
    }
}

/// Builds the caller-side [`WorkspaceReq`] for an isolated Fetcher Box microVM:
/// - Explicitly `Integrity::Untrusted`
/// - `EgressClass::Restricted { policy_id }`
/// - `MountIntent::BranchCommit` on the `Public` cache volume
/// - ZERO secrets
pub fn build_fetcher_workspace_req(
    branch_id: &str,
    cache_volume: &str,
    policy_id: &str,
) -> WorkspaceReq {
    let ws_id = {
        let candidate = format!("oci-fetch-{branch_id}");
        if candidate.len() <= 64 {
            candidate
        } else {
            branch_id.chars().take(64).collect()
        }
    };
    WorkspaceReq {
        id: ws_id,
        integrity: Integrity::Untrusted,
        egress: EgressClass::Restricted {
            policy_id: policy_id.to_string(),
        },
        mounts: vec![MountSpec {
            volume_id: cache_volume.to_string(),
            intent: MountIntent::BranchCommit,
            branch_id: Some(branch_id.to_string()),
        }],
        secrets: Vec::new(),
    }
}

/// Builds a strict host `EgressPolicy` allowlisting ONLY the parsed OCI registry host and port.
/// Fails closed if the registry host is a raw IP literal or invalid domain name.
pub fn build_registry_egress_policy(
    policy_id: &str,
    image_ref: &ImageRef,
) -> Result<EgressPolicy, OciError> {
    let Some(norm_host) = normalize_domain_host(&image_ref.registry_host) else {
        return Err(OciError::InvalidRef(format!(
            "registry host {:?} must be a valid DNS domain name (raw IP literals are blocked by egress-proxy)",
            image_ref.registry_host
        )));
    };
    Ok(EgressPolicy {
        policy_id: policy_id.to_string(),
        allowed_targets: vec![AllowedTarget {
            host: norm_host,
            port: image_ref.registry_port,
            allow_connect: image_ref.registry_port == 443,
        }],
    })
}

/// Narrow execution seam for launching the Fetcher Box microVM (implemented for real Cloud
/// Hypervisor KVM by [`VmmFetcherRunner`] and mockable in offline unit tests).
pub trait FetcherBoxRunner {
    /// Pre-allocates a `0o700` per-run directory so the host can bind
    /// `<run_dir>/vsock.sock_<host_vsock_port>` before starting the VM.
    fn prepare_run_dir(&self) -> Result<PathBuf, OciError>;

    /// Boots the zero-NIC Fetcher Box microVM with `state_branch_dir` mounted RW at `/var/lib/app`
    /// and `egress_bridge` wired to the host `egress-proxy`.
    fn run_fetcher_box(
        &self,
        run_dir: &Path,
        state_branch_dir: &Path,
        egress_bridge: &EgressVsockBridge,
        image_ref: &str,
        timeout: Duration,
    ) -> Result<EphemeralResult, OciError>;
}

/// Real Cloud Hypervisor + `virtiofsd` zero-NIC Fetcher Box runner.
#[derive(Debug, Clone)]
pub struct VmmFetcherRunner {
    pub kernel: PathBuf,
    pub initramfs: Option<PathBuf>,
    pub fetcher_rootfs: PathBuf,
    pub runtime_dir: PathBuf,
    pub cloud_hypervisor_bin: PathBuf,
    pub virtiofsd_bin: PathBuf,
    pub memory_mib: u32,
    pub cpus: u32,
}

impl VmmFetcherRunner {
    pub fn allocate_run_dir(&self) -> Result<PathBuf, OciError> {
        allocate_private_run_dir(&self.runtime_dir, "oci-fetcher")
    }
}

impl FetcherBoxRunner for VmmFetcherRunner {
    fn prepare_run_dir(&self) -> Result<PathBuf, OciError> {
        self.allocate_run_dir()
    }

    fn run_fetcher_box(
        &self,
        run_dir: &Path,
        state_branch_dir: &Path,
        egress_bridge: &EgressVsockBridge,
        image_ref: &str,
        timeout: Duration,
    ) -> Result<EphemeralResult, OciError> {
        let mut limits = ResourceLimits::default_for_box(self.memory_mib);
        limits.strict = std::env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1");
        let cfg = BoxConfig {
            kernel: self.kernel.clone(),
            initramfs: self.initramfs.clone(),
            rootfs_dir: self.fetcher_rootfs.clone(),
            state: Some(StateMount {
                host_dir: state_branch_dir.to_path_buf(),
                read_only: false,
            }),
            secrets_dir: None,
            vsock: None,
            egress_vsock: Some(egress_bridge.clone()),
            memory_mib: self.memory_mib,
            cpus: self.cpus,
            limits: Some(limits),
            runtime_dir: run_dir.to_path_buf(),
            command_override: vec![
                "/bin/alembic-oci-fetch".to_string(),
                "--image".to_string(),
                image_ref.to_string(),
                "--out".to_string(),
                "/var/lib/app".to_string(),
            ],
            cloud_hypervisor_bin: self.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.virtiofsd_bin.clone(),
        };
        Ok(run_ephemeral(&cfg, timeout)?)
    }
}

/// Sealed immutable RO OCI rootfs snapshot returned after Fetcher Box commit.
#[derive(Debug, Clone)]
pub struct FetchedOciSnapshot {
    pub snapshot_id: String,
    pub snapshot_dir: PathBuf,
    /// Sealed RO rootfs path `<state_root>/snapshots/<snap_id>/rootfs`, ready to boot directly
    /// in a zero-NIC KVM microVM with `guest-initramfs`.
    pub rootfs_dir: PathBuf,
    pub meta: OciImageMeta,
    pub serial_log: String,
}

/// Host-side orchestrator for the isolated OCI Fetcher Box pipeline.
pub struct FetcherBoxHost {
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_private_ips_for_test: bool,
    pub timeout: Duration,
    pub trusted_override_pubkeys: Vec<[u8; 32]>,
}

impl Default for FetcherBoxHost {
    fn default() -> Self {
        Self {
            dns_resolver: None,
            #[cfg(any(test, feature = "test-hooks"))]
            allow_private_ips_for_test: false,
            timeout: DEFAULT_FETCH_TIMEOUT,
            trusted_override_pubkeys: Vec::new(),
        }
    }
}

impl FetcherBoxHost {
    /// Executes the full isolated Fetcher Box lifecycle:
    /// 1. Assembles authoritative `SystemSpec` via `HostPolicy::assemble_system_spec` and checks
    ///    Gatekeeper admission (fails closed BEFORE branching or launching if cache volume is
    ///    `Sensitive` or disallowed).
    /// 2. Starts host `egress-proxy` allowlisting ONLY the registry host:port.
    /// 3. Branches the `Public` cache volume in `StateManager`, attaches branch, and launches the
    ///    zero-NIC Fetcher Box microVM wired to `egress-proxy` over `AF_VSOCK`.
    /// 4. Detaches branch after VM exit, validates zero hostile entries (`find_hostile_entries`),
    ///    and CAS-commits into an immutable RO snapshot.
    /// 5. Returns `<state_root>/snapshots/<snap_id>/rootfs` ready to boot directly.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch_oci_via_microvm<D: CoWDriver, R: FetcherBoxRunner>(
        &self,
        host_policy: &HostPolicy,
        state: &mut StateManager<D>,
        runner: &R,
        image_ref_str: &str,
        cache_volume: &str,
        branch_id: &str,
        policy_id: &str,
    ) -> Result<FetchedOciSnapshot, OciError> {
        // 1. Parse image ref, validate admission + cache volume labels, and build egress allowlist.
        let image_ref = ImageRef::parse(image_ref_str)?;
        let workspace_req = build_fetcher_workspace_req(branch_id, cache_volume, policy_id);

        let status = state.status()?;
        verify_volume_mode_matches(host_policy, &status, cache_volume)?;
        let active_leases = collect_live_leases(host_policy, &status);
        let now_epoch_s = current_epoch_s();

        let spec =
            host_policy.assemble_system_spec(workspace_req, active_leases, now_epoch_s, None);
        let decision = admit_workspace_with_keys(&spec, &self.trusted_override_pubkeys);
        if !decision.admitted {
            return Err(OciError::PolicyDenied(decision));
        }

        // Security invariant: Fetcher Box may ONLY write to a Public + Untrusted cache volume,
        // even if `policy_id` was opted into `allowed_restricted_tainted_policies` elsewhere.
        verify_cache_volume_labels(host_policy, cache_volume)?;

        let egress_policy = build_registry_egress_policy(policy_id, &image_ref)?;

        let vol = status
            .volumes
            .iter()
            .find(|v| v.name == cache_volume)
            .ok_or_else(|| {
                OciError::InvalidConfig(format!(
                    "cache volume {cache_volume:?} is not initialized in state store"
                ))
            })?;
        let base_head = vol.head.clone();

        // 2. Prepare run dir and start host egress-proxy allowlisting ONLY the registry host:port.
        let run_dir = runner.prepare_run_dir()?;
        let _run_dir_guard = RunDirGuard(run_dir.clone());

        #[cfg(any(test, feature = "test-hooks"))]
        let proxy_cfg = {
            let mut cfg = ProxyConfig::new(egress_policy);
            cfg.allow_private_ips_for_test = self.allow_private_ips_for_test;
            cfg
        };
        #[cfg(not(any(test, feature = "test-hooks")))]
        let proxy_cfg = ProxyConfig::new(egress_policy);

        let proxy = Arc::new(match &self.dns_resolver {
            Some(resolver) => ProxyServer::new(proxy_cfg, Arc::clone(resolver)),
            None => ProxyServer::with_system_dns(proxy_cfg),
        });

        let egress_sock = run_dir.join(format!("vsock.sock_{EGRESS_VSOCK_PORT}"));
        let _ = fs::remove_file(&egress_sock);
        let listener = UnixListener::bind(&egress_sock)?;
        fs::set_permissions(&egress_sock, Permissions::from_mode(0o600))?;
        let mut egress_proxy_handle = Some(EgressProxyHandle::spawn(listener, proxy));

        let egress_bridge = EgressVsockBridge {
            cid: next_fetcher_cid(),
            host_vsock_port: EGRESS_VSOCK_PORT,
            guest_local_port: EGRESS_GUEST_LOCAL_PORT,
        };

        // 3. Branch Public cache volume in StateManager, mark tainted, attach branch, and launch zero-NIC VM.
        let branch_dir = state.branch_rw_with_intent(
            cache_volume,
            &base_head,
            branch_id,
            BranchIntent::Commit,
        )?;
        // Network-fetched bytes are always untrusted; persist taint before VM launch and commit.
        if let Err(err) = state.set_branch_tainted(branch_id, true) {
            drop(egress_proxy_handle.take());
            let _ = state.discard_branch(branch_id);
            return Err(err.into());
        }
        if let Err(err) = state.attach_branch(branch_id, std::process::id()) {
            drop(egress_proxy_handle.take());
            let _ = state.discard_branch(branch_id);
            return Err(err.into());
        }

        let exec_res = (|| -> Result<FetchedOciSnapshot, OciError> {
            let vm_res = runner.run_fetcher_box(
                &run_dir,
                &branch_dir,
                &egress_bridge,
                &image_ref.raw,
                self.timeout,
            );

            // Shut down host egress-proxy immediately after VM exits and before inspecting state.
            drop(egress_proxy_handle.take());

            // 4. Always detach branch after VM exit before checking or committing.
            let detach_res = state.detach_branch(branch_id);
            let vm_out = vm_res?;
            detach_res?;

            if vm_out.exit_code != 0 {
                return Err(OciError::FetcherBoxFailed {
                    exit_code: vm_out.exit_code,
                    serial_log: vm_out.serial_log,
                });
            }

            // Explicit host-side hostile entry scan before commit (defense-in-depth with seal_ro).
            let hostile = find_hostile_entries(&branch_dir)?;
            if !hostile.is_empty() {
                return Err(OciError::HostileEntries(hostile));
            }

            let rootfs_candidate = branch_dir.join("rootfs");
            let rootfs_meta = fs::symlink_metadata(&rootfs_candidate).map_err(|e| {
                OciError::InvalidConfig(format!(
                    "Fetcher Box did not produce expected rootfs directory: {e}"
                ))
            })?;
            if rootfs_meta.file_type().is_symlink() || !rootfs_meta.file_type().is_dir() {
                return Err(OciError::InvalidConfig(
                    "Fetcher Box rootfs output is not a real directory".to_string(),
                ));
            }

            let meta_bytes =
                read_file_no_follow(&branch_dir, Path::new("oci-meta.json")).map_err(|e| {
                    OciError::InvalidConfig(format!(
                        "Fetcher Box did not produce readable oci-meta.json: {e}"
                    ))
                })?;
            let meta: OciImageMeta = serde_json::from_slice(&meta_bytes)?;

            // CAS-commit unpacked OCI rootfs into an immutable RO snapshot.
            let snapshot_id = state.commit_branch(cache_volume, branch_id)?;
            let snapshot_dir = state.snapshot_path(&snapshot_id);
            let rootfs_dir = snapshot_dir.join("rootfs");

            Ok(FetchedOciSnapshot {
                snapshot_id,
                snapshot_dir,
                rootfs_dir,
                meta,
                serial_log: vm_out.serial_log,
            })
        })();

        drop(egress_proxy_handle);
        if exec_res.is_err() {
            let _ = state.detach_branch(branch_id);
            let _ = state.discard_branch(branch_id);
        }
        exec_res
    }
}

/// Top-level convenience wrapper delegating to [`FetcherBoxHost::fetch_oci_via_microvm`].
#[allow(clippy::too_many_arguments)]
pub fn fetch_oci_via_microvm<D: CoWDriver, R: FetcherBoxRunner>(
    host: &FetcherBoxHost,
    host_policy: &HostPolicy,
    state: &mut StateManager<D>,
    runner: &R,
    image_ref: &str,
    cache_volume: &str,
    branch_id: &str,
    policy_id: &str,
) -> Result<FetchedOciSnapshot, OciError> {
    host.fetch_oci_via_microvm(
        host_policy,
        state,
        runner,
        image_ref,
        cache_volume,
        branch_id,
        policy_id,
    )
}

pub fn allocate_private_run_dir(base_dir: &Path, prefix: &str) -> Result<PathBuf, OciError> {
    let seq = RUNTIME_SEQ.fetch_add(1, Ordering::Relaxed);
    let run_dir = base_dir.join(format!("{prefix}-{}-{seq}", std::process::id()));
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&run_dir)?;
    fs::set_permissions(&run_dir, Permissions::from_mode(0o700))?;
    Ok(run_dir)
}

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn volume_modes_match(gate: GateVolumeMode, live: StateVolumeMode) -> bool {
    matches!(
        (gate, live),
        (GateVolumeMode::Exclusive, StateVolumeMode::Exclusive)
            | (GateVolumeMode::Branchable, StateVolumeMode::Branchable)
    )
}

fn verify_cache_volume_labels(
    host_policy: &HostPolicy,
    cache_volume: &str,
) -> Result<(), OciError> {
    let pol_vol = host_policy
        .volumes
        .iter()
        .find(|v| v.id == cache_volume)
        .ok_or_else(|| {
            OciError::InvalidConfig(format!(
                "cache volume {cache_volume:?} is not declared in HostPolicy"
            ))
        })?;
    if pol_vol.sensitivity != Sensitivity::Public {
        return Err(OciError::InvalidConfig(format!(
            "OCI Fetcher Box cache volume {cache_volume:?} must have Sensitivity::Public (got {:?})",
            pol_vol.sensitivity
        )));
    }
    if pol_vol.integrity != Integrity::Untrusted {
        return Err(OciError::InvalidConfig(format!(
            "OCI Fetcher Box cache volume {cache_volume:?} must have Integrity::Untrusted (got {:?})",
            pol_vol.integrity
        )));
    }
    Ok(())
}

fn verify_volume_mode_matches(
    host_policy: &HostPolicy,
    status: &state_btrfs::StatusReport,
    cache_volume: &str,
) -> Result<(), OciError> {
    if let (Some(pol_vol), Some(live_vol)) = (
        host_policy.volumes.iter().find(|v| v.id == cache_volume),
        status.volumes.iter().find(|v| v.name == cache_volume),
    ) && !volume_modes_match(pol_vol.mode, live_vol.mode)
    {
        return Err(OciError::InvalidConfig(format!(
            "volume {cache_volume:?} mode mismatch: HostPolicy declares {:?} but StateManager has {:?}",
            pol_vol.mode, live_vol.mode
        )));
    }
    Ok(())
}

fn collect_live_leases(
    host_policy: &HostPolicy,
    status: &state_btrfs::StatusReport,
) -> Vec<ActiveLease> {
    let known_vols: BTreeSet<&str> = host_policy.volumes.iter().map(|v| v.id.as_str()).collect();
    let mut leases = Vec::new();
    for vol in &status.volumes {
        if !known_vols.contains(vol.name.as_str()) {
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
        if let Some(l) = lease {
            leases.push(l);
        }
    }
    for br in &status.branches {
        if br.intent == BranchIntent::Commit && known_vols.contains(br.volume.as_str()) {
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

struct RunDirGuard(PathBuf);

impl Drop for RunDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct EgressProxyHandle {
    shutdown: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl EgressProxyHandle {
    fn spawn(listener: UnixListener, proxy: Arc<ProxyServer>) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            let _ = serve_unix_listener_until(listener, proxy, flag);
        });
        Self {
            shutdown,
            thread: Some(handle),
        }
    }
}

impl Drop for EgressProxyHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}
