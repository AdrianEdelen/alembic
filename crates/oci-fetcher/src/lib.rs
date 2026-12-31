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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alembic_egress_proxy::{
    AllowedTarget, DnsResolver, EgressPolicy, EgressProxyHandle, ProxyConfig, ProxyServer,
    normalize_domain_host,
};
use alembic_gatekeeper::persist::{AtomicFileLock, atomic_write_json, lock_path_for};
use alembic_gatekeeper::{
    ActiveLease, AdmissionDecision, EgressClass, HostPolicy, Integrity, LeaseKind, MountIntent,
    MountSpec, Sensitivity, VolumeMode as GateVolumeMode, WorkspaceReq, admit_workspace_with_keys,
    validate_id,
};
use alembic_vmm::{
    BoxConfig, DEFAULT_BOX_CPUS, DEFAULT_BOX_MEMORY_MIB, DEFAULT_EGRESS_GUEST_LOCAL_PORT,
    DEFAULT_EGRESS_VSOCK_PORT, EgressVsockBridge, EphemeralResult, ResourceLimits, RunDirGuard,
    StateMount, VmmError, create_private_run_dir, next_vsock_cid, run_ephemeral_cancellable,
};
use serde::{Deserialize, Serialize};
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

const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(180);
const DEFAULT_FETCH_PROXY_IO_TIMEOUT: Duration = Duration::from_secs(60);

static OCI_ID_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_oci_unique_id(prefix: &str, existing: &BTreeSet<String>) -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    loop {
        let seq = OCI_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = format!("{prefix}-{ms:x}-{seq}");
        if !existing.contains(&candidate) {
            return candidate;
        }
    }
}

/// Computes lowercase 64-character hex SHA-256 digest of `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> String {
    alembic_gatekeeper::persist::encode_hex(&Sha256::digest(bytes))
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
            Self::FetcherBoxFailed {
                exit_code,
                serial_log,
            } => {
                let tail: String = serial_log
                    .lines()
                    .rev()
                    .take(12)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n");
                if tail.is_empty() {
                    write!(f, "Fetcher Box microVM failed with exit code {exit_code}")
                } else {
                    write!(
                        f,
                        "Fetcher Box microVM failed with exit code {exit_code}:\n{tail}"
                    )
                }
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

/// Builds a strict host `EgressPolicy` allowlisting ONLY the parsed OCI registry host:port
/// plus known auth/CDN hosts for standard upstream registries (zero wildcards, zero private IPs).
pub fn build_registry_egress_policy(
    policy_id: &str,
    image_ref: &ImageRef,
) -> Result<EgressPolicy, OciError> {
    build_registry_egress_policy_with_extras(policy_id, image_ref, &[])
}

pub fn build_registry_egress_policy_with_extras(
    policy_id: &str,
    image_ref: &ImageRef,
    extra_targets: &[AllowedTarget],
) -> Result<EgressPolicy, OciError> {
    let Some(norm_host) = normalize_domain_host(&image_ref.registry_host) else {
        return Err(OciError::InvalidRef(format!(
            "registry host {:?} must be a valid DNS domain name (raw IP literals are blocked by egress-proxy)",
            image_ref.registry_host
        )));
    };
    let mut allowed_targets = vec![AllowedTarget {
        host: norm_host.clone(),
        port: image_ref.registry_port,
        allow_connect: image_ref.registry_port == 443,
        force_tls: false,
        auth_header: None,
    }];
    let builtin_extras: &[&str] = match norm_host.as_str() {
        "registry-1.docker.io" => &["auth.docker.io", "production.cloudflare.docker.com"],
        "ghcr.io" => &["pkg-containers.githubusercontent.com"],
        "quay.io" => &["cdn01.quay.io", "cdn02.quay.io", "cdn03.quay.io"],
        _ => &[],
    };
    for host in builtin_extras {
        allowed_targets.push(AllowedTarget {
            host: (*host).to_string(),
            port: 443,
            allow_connect: true,
            force_tls: false,
            auth_header: None,
        });
    }
    for extra in extra_targets {
        if let Some(h) = normalize_domain_host(&extra.host)
            && extra.port > 0
            && !allowed_targets
                .iter()
                .any(|t| t.host == h && t.port == extra.port)
        {
            allowed_targets.push(AllowedTarget {
                host: h,
                port: extra.port,
                allow_connect: extra.allow_connect,
                force_tls: extra.force_tls,
                auth_header: extra.auth_header.clone(),
            });
        }
    }
    Ok(EgressPolicy {
        policy_id: policy_id.to_string(),
        allowed_targets,
    })
}

/// Content-addressed chain IDs matching OCI layer stacking (`c_0 = H(l_0)`, `c_i = H(c_{i-1} " " l_i)`).
pub fn compute_chain_ids(layer_digests: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(layer_digests.len());
    let mut prev: Option<String> = None;
    for digest in layer_digests {
        let id = match prev.as_deref() {
            None => sha256_bytes(digest.as_bytes()),
            Some(p) => sha256_bytes(format!("{p} {digest}").as_bytes()),
        };
        out.push(id.clone());
        prev = Some(id);
    }
    out
}

pub const OCI_CACHE_INDEX_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedOciImage {
    pub alias: String,
    pub image_ref: String,
    pub manifest_sha256: String,
    pub config_digest: String,
    pub layer_digests: Vec<String>,
    pub snapshot_id: String,
    pub rootfs_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OciCacheIndex {
    version: u32,
    #[serde(default)]
    images: BTreeMap<String, CachedOciImage>,
    #[serde(default)]
    chains: BTreeMap<String, String>,
}

impl Default for OciCacheIndex {
    fn default() -> Self {
        Self {
            version: OCI_CACHE_INDEX_VERSION,
            images: BTreeMap::new(),
            chains: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedOciImage {
    pub alias: String,
    pub removed: bool,
    pub pruned_snapshots: Vec<String>,
}

/// Atomic, flock-protected index of pulled OCI images and reusable RO layer chain snapshots.
#[derive(Debug, Clone)]
pub struct OciCacheStore {
    path: PathBuf,
}

impl OciCacheStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Acquire an exclusive cross-process pull/GC lock separate from `cache.json.lock` so
    /// read-only `list_images()`/`get_image()` remain responsive during pulls.
    pub fn lock_pull(&self) -> Result<AtomicFileLock, OciError> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
        Ok(AtomicFileLock::acquire(&dir.join("pull.lock"))?)
    }

    pub fn list_images(&self) -> Result<Vec<CachedOciImage>, OciError> {
        let index = self.load_unlocked()?;
        Ok(index.images.into_values().collect())
    }

    pub fn get_image(&self, alias: &str) -> Result<Option<CachedOciImage>, OciError> {
        let index = self.load_unlocked()?;
        Ok(index.images.get(alias).cloned())
    }

    /// Remove `alias` from the cache index and garbage-collect unreferenced RO layer chain
    /// snapshots leaf-first from `state`. Snapshots pinned by live branches or volume HEADs
    /// are skipped without failing removal.
    pub fn remove_image_and_gc<D: CoWDriver>(
        &self,
        state: &mut StateManager<D>,
        alias: &str,
    ) -> Result<RemovedOciImage, OciError> {
        validate_id(alias)
            .map_err(|e| OciError::InvalidConfig(format!("invalid alias {alias:?}: {e}")))?;
        let _pull_lock = self.lock_pull()?;

        let (removed, candidates) = self.update(|idx| {
            let Some(img) = idx.images.remove(alias) else {
                return Ok((false, Vec::new()));
            };
            let mut live_chain_ids = BTreeSet::new();
            let mut live_snaps = BTreeSet::new();
            for surviving in idx.images.values() {
                live_snaps.insert(surviving.snapshot_id.clone());
                for cid in compute_chain_ids(&surviving.layer_digests) {
                    live_chain_ids.insert(cid);
                }
            }
            let surviving_chain_snaps: BTreeSet<String> = idx
                .chains
                .iter()
                .filter(|(k, _)| live_chain_ids.contains(*k))
                .map(|(_, v)| v.clone())
                .collect();
            let mut candidate_set = BTreeSet::new();
            if !live_snaps.contains(&img.snapshot_id)
                && !surviving_chain_snaps.contains(&img.snapshot_id)
            {
                candidate_set.insert(img.snapshot_id);
            }
            for (k, snap_id) in &idx.chains {
                if !live_chain_ids.contains(k)
                    && !live_snaps.contains(snap_id)
                    && !surviving_chain_snaps.contains(snap_id)
                {
                    candidate_set.insert(snap_id.clone());
                }
            }
            Ok((true, candidate_set.into_iter().collect::<Vec<_>>()))
        })?;

        if !removed {
            return Ok(RemovedOciImage {
                alias: alias.to_string(),
                removed: false,
                pruned_snapshots: Vec::new(),
            });
        }

        // Delete snapshots leaf-first: repeat passes while at least one child snapshot is removed.
        // Only drop chain entries from cache.json once their snapshot is deleted or confirmed absent
        // so PolicyViolation-pinned snapshots remain tracked for later GC.
        let mut remaining = candidates;
        let mut pruned_snapshots = Vec::new();
        let mut removed_or_absent = BTreeSet::new();
        loop {
            let mut next_remaining = Vec::new();
            let mut progress = false;
            for sid in remaining {
                match state.delete_unreferenced_snapshot(&sid) {
                    Ok(true) => {
                        removed_or_absent.insert(sid.clone());
                        pruned_snapshots.push(sid);
                        progress = true;
                    }
                    Ok(false) => {
                        removed_or_absent.insert(sid);
                        progress = true;
                    }
                    Err(StateError::PolicyViolation(_)) => {
                        next_remaining.push(sid);
                    }
                    Err(e) => return Err(OciError::State(e)),
                }
            }
            if !progress || next_remaining.is_empty() {
                break;
            }
            remaining = next_remaining;
        }

        if !removed_or_absent.is_empty() {
            self.update(|idx| {
                let mut live_chain_ids = BTreeSet::new();
                for surviving in idx.images.values() {
                    for cid in compute_chain_ids(&surviving.layer_digests) {
                        live_chain_ids.insert(cid);
                    }
                }
                idx.chains.retain(|k, sid| {
                    live_chain_ids.contains(k) || !removed_or_absent.contains(sid)
                });
                Ok(())
            })?;
        }

        Ok(RemovedOciImage {
            alias: alias.to_string(),
            removed: true,
            pruned_snapshots,
        })
    }

    fn load_unlocked(&self) -> Result<OciCacheIndex, OciError> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(OciCacheIndex::default()),
            Err(e) => return Err(OciError::Io(e)),
        };
        let index: OciCacheIndex = serde_json::from_slice(&bytes)?;
        if index.version != OCI_CACHE_INDEX_VERSION {
            return Err(OciError::InvalidConfig(format!(
                "unsupported OCI cache index version {}",
                index.version
            )));
        }
        Ok(index)
    }

    fn update<F, T>(&self, f: F) -> Result<T, OciError>
    where
        F: FnOnce(&mut OciCacheIndex) -> Result<T, OciError>,
    {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let _lock = AtomicFileLock::acquire(&lock_path_for(&self.path))?;
        let mut index = self.load_unlocked()?;
        let out = f(&mut index)?;
        atomic_write_json(&self.path, &index)?;
        Ok(out)
    }
}

#[derive(Debug, Clone)]
pub struct CachedPullOutcome {
    pub image: CachedOciImage,
    pub cached_layers_reused: usize,
}

/// Narrow execution seam for launching the Fetcher Box microVM (implemented for real Cloud
/// Parameters for a single isolated Fetcher Box execution.
pub struct FetcherBoxRunOpts<'a> {
    pub run_dir: &'a Path,
    pub state_branch_dir: &'a Path,
    pub egress_bridge: &'a EgressVsockBridge,
    pub image_ref: &'a str,
    pub extra_args: &'a [String],
    pub timeout: Duration,
}

/// Request for `FetcherBoxHost::fetch_oci_via_microvm`.
pub struct FetchMicrovmReq<'a> {
    pub host_policy: &'a HostPolicy,
    pub image_ref: &'a str,
    pub cache_volume: &'a str,
    pub branch_id: &'a str,
    pub policy_id: &'a str,
}

/// Request for `FetcherBoxHost::pull_cached_oci_via_microvm`.
pub struct PullCachedOciReq<'a> {
    pub host_policy: &'a HostPolicy,
    pub cache: &'a OciCacheStore,
    pub alias: &'a str,
    pub image_ref: &'a str,
    pub cache_volume: &'a str,
    pub policy_id: &'a str,
}

struct FetcherBranchReq<'a> {
    cache_volume: &'a str,
    base_snap: &'a str,
    branch_id: &'a str,
    intent: BranchIntent,
    egress_policy: &'a EgressPolicy,
    image_ref: &'a str,
    extra_args: &'a [String],
    always_discard: bool,
}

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

    /// Variant passing extra `alembic-oci-fetch` flags (`--resolve-only`, `--layer-start`, `--layer-end`).
    fn run_fetcher_box_with_args(
        &self,
        run_dir: &Path,
        state_branch_dir: &Path,
        egress_bridge: &EgressVsockBridge,
        image_ref: &str,
        extra_args: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult, OciError> {
        if extra_args.is_empty() {
            self.run_fetcher_box(run_dir, state_branch_dir, egress_bridge, image_ref, timeout)
        } else {
            Err(OciError::InvalidConfig(
                "FetcherBoxRunner does not support extra_args".to_string(),
            ))
        }
    }

    /// Variant notifying `on_vmm_pid` once the child microVM PID is known.
    fn run_fetcher_box_with_pid_hook(
        &self,
        opts: &FetcherBoxRunOpts<'_>,
        _on_vmm_pid: &dyn Fn(u32),
    ) -> Result<EphemeralResult, OciError> {
        self.run_fetcher_box_with_args(
            opts.run_dir,
            opts.state_branch_dir,
            opts.egress_bridge,
            opts.image_ref,
            opts.extra_args,
            opts.timeout,
        )
    }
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
    pub cgroup_strict: bool,
    pub shutdown: Option<&'static AtomicBool>,
}

impl Default for VmmFetcherRunner {
    fn default() -> Self {
        Self {
            kernel: PathBuf::new(),
            initramfs: None,
            fetcher_rootfs: PathBuf::new(),
            runtime_dir: PathBuf::new(),
            cloud_hypervisor_bin: PathBuf::from("cloud-hypervisor"),
            virtiofsd_bin: PathBuf::from("virtiofsd"),
            memory_mib: DEFAULT_BOX_MEMORY_MIB,
            cpus: DEFAULT_BOX_CPUS,
            cgroup_strict: false,
            shutdown: None,
        }
    }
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
        self.run_fetcher_box_with_pid_hook(
            &FetcherBoxRunOpts {
                run_dir,
                state_branch_dir,
                egress_bridge,
                image_ref,
                extra_args: &[],
                timeout,
            },
            &|_| {},
        )
    }

    fn run_fetcher_box_with_args(
        &self,
        run_dir: &Path,
        state_branch_dir: &Path,
        egress_bridge: &EgressVsockBridge,
        image_ref: &str,
        extra_args: &[String],
        timeout: Duration,
    ) -> Result<EphemeralResult, OciError> {
        self.run_fetcher_box_with_pid_hook(
            &FetcherBoxRunOpts {
                run_dir,
                state_branch_dir,
                egress_bridge,
                image_ref,
                extra_args,
                timeout,
            },
            &|_| {},
        )
    }

    fn run_fetcher_box_with_pid_hook(
        &self,
        opts: &FetcherBoxRunOpts<'_>,
        on_vmm_pid: &dyn Fn(u32),
    ) -> Result<EphemeralResult, OciError> {
        let mut limits = ResourceLimits::default_for_box(self.memory_mib);
        limits.strict =
            self.cgroup_strict || std::env::var("ALEMBIC_CGROUP_STRICT").as_deref() == Ok("1");
        let mut command_override = vec![
            "/bin/alembic-oci-fetch".to_string(),
            "--image".to_string(),
            opts.image_ref.to_string(),
            "--out".to_string(),
            "/var/lib/app".to_string(),
        ];
        command_override.extend(opts.extra_args.iter().cloned());
        let cfg = BoxConfig {
            kernel: self.kernel.clone(),
            initramfs: self.initramfs.clone(),
            rootfs_dir: self.fetcher_rootfs.clone(),
            state: Some(StateMount {
                host_dir: opts.state_branch_dir.to_path_buf(),
                read_only: false,
            }),
            secrets_dir: None,
            vsock: None,
            egress_vsock: Some(opts.egress_bridge.clone()),
            planner_vsock: None,
            pty_vsock: None,
            memory_mib: self.memory_mib,
            cpus: self.cpus,
            limits: Some(limits),
            runtime_dir: opts.run_dir.to_path_buf(),
            command_override,
            cloud_hypervisor_bin: self.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: self.virtiofsd_bin.clone(),
        };
        let never = AtomicBool::new(false);
        let cancel = self.shutdown.unwrap_or(&never);
        Ok(run_ephemeral_cancellable(
            &cfg,
            opts.timeout,
            cancel,
            on_vmm_pid,
            |_| {},
        )?)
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
    pub extra_egress_targets: Vec<AllowedTarget>,
    pub extra_ca_pem: Option<Vec<u8>>,
}

impl Default for FetcherBoxHost {
    fn default() -> Self {
        Self {
            dns_resolver: None,
            #[cfg(any(test, feature = "test-hooks"))]
            allow_private_ips_for_test: false,
            timeout: DEFAULT_FETCH_TIMEOUT,
            trusted_override_pubkeys: Vec::new(),
            extra_egress_targets: Vec::new(),
            extra_ca_pem: None,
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
    pub fn fetch_oci_via_microvm<D: CoWDriver, R: FetcherBoxRunner>(
        &self,
        state: &mut StateManager<D>,
        runner: &R,
        req: &FetchMicrovmReq<'_>,
    ) -> Result<FetchedOciSnapshot, OciError> {
        // 1. Parse image ref, validate admission + cache volume labels, and build egress allowlist.
        let image_ref = ImageRef::parse(req.image_ref)?;
        let workspace_req =
            build_fetcher_workspace_req(req.branch_id, req.cache_volume, req.policy_id);

        let status = state.status()?;
        verify_volume_mode_matches(req.host_policy, &status, req.cache_volume)?;
        let active_leases = collect_live_leases(req.host_policy, &status);
        let now_epoch_s = current_epoch_s();

        let spec =
            req.host_policy
                .assemble_system_spec(workspace_req, active_leases, now_epoch_s, None);
        let decision = admit_workspace_with_keys(&spec, &self.trusted_override_pubkeys);
        if !decision.admitted {
            return Err(OciError::PolicyDenied(decision));
        }

        // Security invariant: Fetcher Box may ONLY write to a Public + Untrusted cache volume,
        // even if `policy_id` was opted into `allowed_restricted_tainted_policies` elsewhere.
        verify_cache_volume_labels(req.host_policy, req.cache_volume)?;

        let egress_policy = build_registry_egress_policy_with_extras(
            req.policy_id,
            &image_ref,
            &self.extra_egress_targets,
        )?;

        let vol = status
            .volumes
            .iter()
            .find(|v| v.name == req.cache_volume)
            .ok_or_else(|| {
                OciError::InvalidConfig(format!(
                    "cache volume {:?} is not initialized in state store",
                    req.cache_volume
                ))
            })?;
        let base_head = vol.head.clone();

        // 2-4. Run isolated Fetcher Box using shared branch/proxy/cleanup helper.
        self.run_fetcher_branch(
            state,
            runner,
            &FetcherBranchReq {
                cache_volume: req.cache_volume,
                base_snap: &base_head,
                branch_id: req.branch_id,
                intent: BranchIntent::Commit,
                egress_policy: &egress_policy,
                image_ref: &image_ref.raw,
                extra_args: &[],
                always_discard: false,
            },
            |state, branch_dir, vm_out| {
                let (meta, _) = validate_fetcher_rootfs_output(branch_dir)?;
                let snapshot_id = state.commit_branch(req.cache_volume, req.branch_id)?;
                let snapshot_dir = state.snapshot_path(&snapshot_id);
                let rootfs_dir = snapshot_dir.join("rootfs");
                Ok(FetchedOciSnapshot {
                    snapshot_id,
                    snapshot_dir,
                    rootfs_dir,
                    meta,
                    serial_log: vm_out.serial_log,
                })
            },
        )
    }

    /// Pulls an OCI image using content-addressed RO layer chain caching backed by
    /// `StateManager::seal_branch_retained` snapshots on `cache_volume`.
    pub fn pull_cached_oci_via_microvm<D: CoWDriver, R: FetcherBoxRunner>(
        &self,
        state: &mut StateManager<D>,
        runner: &R,
        req: &PullCachedOciReq<'_>,
    ) -> Result<CachedPullOutcome, OciError> {
        validate_id(req.alias)
            .map_err(|e| OciError::InvalidConfig(format!("invalid alias {:?}: {e}", req.alias)))?;
        let image_ref = ImageRef::parse(req.image_ref)?;
        // Serialize concurrent pulls/GC on this cache store so shared `oci-chain-*` snapshots never collide.
        let _pull_lock = req.cache.lock_pull()?;

        let status = state.status()?;
        verify_volume_mode_matches(req.host_policy, &status, req.cache_volume)?;
        let vol_head = status
            .volumes
            .iter()
            .find(|v| v.name == req.cache_volume)
            .ok_or_else(|| {
                OciError::InvalidConfig(format!(
                    "cache volume {:?} is not initialized in state store",
                    req.cache_volume
                ))
            })?
            .head
            .clone();

        // 1. Resolve manifest & config inside a throwaway Discard Fetcher Box (no layer downloads).
        let live_branches: BTreeSet<String> =
            status.branches.iter().map(|b| b.id.clone()).collect();
        let resolve_branch = next_oci_unique_id("oci-res", &live_branches);
        let workspace_req =
            build_fetcher_workspace_req(&resolve_branch, req.cache_volume, req.policy_id);
        let active_leases = collect_live_leases(req.host_policy, &status);
        let spec = req.host_policy.assemble_system_spec(
            workspace_req,
            active_leases,
            current_epoch_s(),
            None,
        );
        let decision = admit_workspace_with_keys(&spec, &self.trusted_override_pubkeys);
        if !decision.admitted {
            return Err(OciError::PolicyDenied(decision));
        }
        verify_cache_volume_labels(req.host_policy, req.cache_volume)?;
        let egress_policy = build_registry_egress_policy_with_extras(
            req.policy_id,
            &image_ref,
            &self.extra_egress_targets,
        )?;

        let resolve_args = ["--resolve-only".to_string()];
        let meta_bytes = self.run_fetcher_branch(
            state,
            runner,
            &FetcherBranchReq {
                cache_volume: req.cache_volume,
                base_snap: &vol_head,
                branch_id: &resolve_branch,
                intent: BranchIntent::Discard,
                egress_policy: &egress_policy,
                image_ref: &image_ref.raw,
                extra_args: &resolve_args,
                always_discard: true,
            },
            |_state, branch_dir, _vm_out| {
                read_file_no_follow(branch_dir, Path::new("resolved-manifest.json")).map_err(|e| {
                    OciError::InvalidConfig(format!(
                        "Fetcher Box missing readable resolved-manifest.json: {e}"
                    ))
                })
            },
        )?;
        let meta: OciImageMeta = serde_json::from_slice(&meta_bytes)?;
        let chain_ids = compute_chain_ids(&meta.layer_digests);
        let total = chain_ids.len();
        if total == 0 {
            return Err(OciError::InvalidConfig(
                "resolved OCI manifest has zero layers".to_string(),
            ));
        }

        let mut live_snaps: BTreeSet<String> = state
            .status()?
            .snapshots
            .into_iter()
            .map(|s| s.id)
            .collect();
        let existing_index = req.cache.load_unlocked()?;
        let mut hit_idx: Option<(usize, String)> = None;
        for (i, cid) in chain_ids.iter().enumerate() {
            if let Some(snap_id) = existing_index.chains.get(cid)
                && live_snaps.contains(snap_id)
            {
                hit_idx = Some((i, snap_id.clone()));
            } else {
                break;
            }
        }

        // Full layer chain hit ONLY when config_digest also matches (prevents cross-image
        // Entrypoint/Cmd/Env poisoning) and oci-meta.json is verified via O_NOFOLLOW.
        if let Some((k, snap_id)) = &hit_idx
            && *k + 1 == total
        {
            let snap_dir = state.snapshot_path(snap_id);
            let rootfs_dir = snap_dir.join("rootfs");
            let config_matches = existing_index
                .images
                .values()
                .any(|im| im.snapshot_id == *snap_id && im.config_digest == meta.config_digest);
            let image = CachedOciImage {
                alias: req.alias.to_string(),
                image_ref: meta.image_ref.clone(),
                manifest_sha256: meta.manifest_sha256.clone(),
                config_digest: meta.config_digest.clone(),
                layer_digests: meta.layer_digests.clone(),
                snapshot_id: snap_id.clone(),
                rootfs_dir,
            };
            if config_matches
                && state
                    .read_snapshot_file(snap_id, Path::new("rootfs/etc/alembic/oci-meta.json"))
                    .is_ok()
            {
                req.cache.update(|idx| {
                    idx.images.insert(req.alias.to_string(), image.clone());
                    Ok(())
                })?;
                return Ok(CachedPullOutcome {
                    image,
                    cached_layers_reused: total,
                });
            }
        }

        // Pin layer fetches to the resolved manifest digest so mutable tags cannot drift mid-pull.
        let pinned_ref = format!(
            "{}://{}/{}@sha256:{}",
            if image_ref.use_https { "https" } else { "http" },
            image_ref.authority(),
            image_ref.repo,
            meta.manifest_sha256
        );

        // Fetch missing layers in at most two Fetcher Box runs (sealing base layer c_0 on cold miss
        // when total > 1 so subsequent images sharing layer 0 reuse it with zero re-downloads).
        let (base_snap, start_layer, reused) = match hit_idx {
            Some((k, snap_id)) if k + 1 < total => (snap_id, k + 1, k + 1),
            _ if total > 1 => {
                let c0 = &chain_ids[0];
                let base_snap0 = format!("oci-chain-{}", &c0[..16]);
                let snap0_id = if live_snaps.contains(&base_snap0) {
                    next_oci_unique_id(&base_snap0, &live_snaps)
                } else {
                    base_snap0
                };
                live_snaps.insert(snap0_id.clone());
                let b0 = next_oci_unique_id("oci-l0", &live_branches);
                let extra0 = vec![
                    "--layer-start".to_string(),
                    "0".to_string(),
                    "--layer-end".to_string(),
                    "1".to_string(),
                ];
                let snap0_dir = self.run_and_seal_retained(
                    state,
                    runner,
                    &FetcherBranchReq {
                        cache_volume: req.cache_volume,
                        base_snap: &vol_head,
                        branch_id: &b0,
                        intent: BranchIntent::Commit,
                        egress_policy: &egress_policy,
                        image_ref: &pinned_ref,
                        extra_args: &extra0,
                        always_discard: false,
                    },
                    &snap0_id,
                    false,
                )?;
                let _ = snap0_dir;
                req.cache.update(|idx| {
                    idx.chains.insert(c0.clone(), snap0_id.clone());
                    Ok(())
                })?;
                (snap0_id, 1, 0)
            }
            _ => (vol_head, 0, 0),
        };

        let final_chain = &chain_ids[total - 1];
        let base_final_snap = format!("oci-chain-{}", &final_chain[..16]);
        let final_snap_id = if live_snaps.contains(&base_final_snap) {
            next_oci_unique_id(&base_final_snap, &live_snaps)
        } else {
            base_final_snap
        };
        let bf = next_oci_unique_id("oci-lf", &live_branches);
        let extra_final = vec![
            "--layer-start".to_string(),
            start_layer.to_string(),
            "--layer-end".to_string(),
            total.to_string(),
        ];
        let final_snap_dir = self.run_and_seal_retained(
            state,
            runner,
            &FetcherBranchReq {
                cache_volume: req.cache_volume,
                base_snap: &base_snap,
                branch_id: &bf,
                intent: BranchIntent::Commit,
                egress_policy: &egress_policy,
                image_ref: &pinned_ref,
                extra_args: &extra_final,
                always_discard: false,
            },
            &final_snap_id,
            true,
        )?;
        let rootfs_dir = final_snap_dir.join("rootfs");
        let image = CachedOciImage {
            alias: req.alias.to_string(),
            image_ref: meta.image_ref,
            manifest_sha256: meta.manifest_sha256,
            config_digest: meta.config_digest,
            layer_digests: meta.layer_digests,
            snapshot_id: final_snap_id.clone(),
            rootfs_dir,
        };
        req.cache.update(|idx| {
            idx.chains.insert(final_chain.clone(), final_snap_id);
            idx.images.insert(req.alias.to_string(), image.clone());
            Ok(())
        })?;
        Ok(CachedPullOutcome {
            image,
            cached_layers_reused: reused,
        })
    }

    fn run_and_seal_retained<D: CoWDriver, R: FetcherBoxRunner>(
        &self,
        state: &mut StateManager<D>,
        runner: &R,
        req: &FetcherBranchReq<'_>,
        snap_id: &str,
        require_oci_meta: bool,
    ) -> Result<PathBuf, OciError> {
        self.run_fetcher_branch(state, runner, req, |state, branch_dir, _vm_out| {
            if require_oci_meta {
                let _ = validate_fetcher_rootfs_output(branch_dir)?;
            } else {
                let hostile = find_hostile_entries(branch_dir)?;
                if !hostile.is_empty() {
                    return Err(OciError::HostileEntries(hostile));
                }
                validate_fetcher_rootfs_dir(branch_dir)?;
            }
            Ok(state.seal_branch_retained(req.branch_id, snap_id)?)
        })
    }

    fn run_fetcher_branch<D: CoWDriver, R: FetcherBoxRunner, T, F>(
        &self,
        state: &mut StateManager<D>,
        runner: &R,
        req: &FetcherBranchReq<'_>,
        on_success: F,
    ) -> Result<T, OciError>
    where
        F: FnOnce(&mut StateManager<D>, &Path, EphemeralResult) -> Result<T, OciError>,
    {
        let run_dir = runner.prepare_run_dir()?;
        let _run_dir_guard = RunDirGuard(run_dir.clone());
        let mut egress_proxy_handle = Some(self.spawn_proxy(&run_dir, req.egress_policy)?);
        let egress_bridge = EgressVsockBridge {
            cid: next_vsock_cid(),
            host_vsock_port: DEFAULT_EGRESS_VSOCK_PORT,
            guest_local_port: DEFAULT_EGRESS_GUEST_LOCAL_PORT,
        };

        let branch_dir = state.branch_rw_with_intent(
            req.cache_volume,
            req.base_snap,
            req.branch_id,
            req.intent,
        )?;
        // Network-fetched bytes are always untrusted; persist taint before VM launch.
        if let Err(err) = state.set_branch_tainted(req.branch_id, true) {
            drop(egress_proxy_handle.take());
            let _ = state.discard_branch(req.branch_id);
            return Err(err.into());
        }
        if let Err(err) = state.attach_branch(req.branch_id, std::process::id()) {
            drop(egress_proxy_handle.take());
            let _ = state.discard_branch(req.branch_id);
            return Err(err.into());
        }

        let res = (|| -> Result<T, OciError> {
            let vm_res = {
                let pid_state = std::cell::RefCell::new(&mut *state);
                let run_opts = FetcherBoxRunOpts {
                    run_dir: &run_dir,
                    state_branch_dir: &branch_dir,
                    egress_bridge: &egress_bridge,
                    image_ref: req.image_ref,
                    extra_args: req.extra_args,
                    timeout: self.timeout,
                };
                runner.run_fetcher_box_with_pid_hook(&run_opts, &|vmm_pid| {
                    let _ = pid_state.borrow_mut().transfer_branch_attachment(
                        req.branch_id,
                        std::process::id(),
                        vmm_pid,
                    );
                })
            };
            drop(egress_proxy_handle.take());
            let detach_res = state.detach_branch(req.branch_id);
            let vm_out = vm_res?;
            detach_res?;
            if vm_out.exit_code != 0 {
                return Err(OciError::FetcherBoxFailed {
                    exit_code: vm_out.exit_code,
                    serial_log: vm_out.serial_log,
                });
            }
            on_success(state, &branch_dir, vm_out)
        })();

        drop(egress_proxy_handle);
        if req.always_discard || res.is_err() {
            let _ = state.detach_branch(req.branch_id);
            let _ = state.discard_branch(req.branch_id);
        }
        res
    }

    fn spawn_proxy(
        &self,
        run_dir: &Path,
        egress_policy: &EgressPolicy,
    ) -> Result<EgressProxyHandle, OciError> {
        #[cfg(any(test, feature = "test-hooks"))]
        let proxy_cfg = {
            let mut cfg = ProxyConfig::new(egress_policy.clone());
            cfg.max_resp_bytes = DEFAULT_MAX_BYTES;
            cfg.io_timeout = DEFAULT_FETCH_PROXY_IO_TIMEOUT;
            cfg.extra_ca_pem = self.extra_ca_pem.clone();
            cfg.allow_private_ips_for_test = self.allow_private_ips_for_test;
            cfg
        };
        #[cfg(not(any(test, feature = "test-hooks")))]
        let proxy_cfg = {
            let mut cfg = ProxyConfig::new(egress_policy.clone());
            cfg.max_resp_bytes = DEFAULT_MAX_BYTES;
            cfg.io_timeout = DEFAULT_FETCH_PROXY_IO_TIMEOUT;
            cfg.extra_ca_pem = self.extra_ca_pem.clone();
            cfg
        };

        let proxy = Arc::new(match &self.dns_resolver {
            Some(resolver) => ProxyServer::try_new(proxy_cfg, Arc::clone(resolver))?,
            None => {
                ProxyServer::try_new(proxy_cfg, Arc::new(alembic_egress_proxy::SystemDnsResolver))?
            }
        });
        let egress_sock = run_dir.join(format!("vsock.sock_{DEFAULT_EGRESS_VSOCK_PORT}"));
        let _ = fs::remove_file(&egress_sock);
        let listener = UnixListener::bind(&egress_sock)?;
        fs::set_permissions(&egress_sock, Permissions::from_mode(0o600))?;
        Ok(EgressProxyHandle::spawn(listener, proxy))
    }
}

fn validate_fetcher_rootfs_dir(branch_dir: &Path) -> Result<(), OciError> {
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
    Ok(())
}

fn validate_fetcher_rootfs_output(branch_dir: &Path) -> Result<(OciImageMeta, ()), OciError> {
    let hostile = find_hostile_entries(branch_dir)?;
    if !hostile.is_empty() {
        return Err(OciError::HostileEntries(hostile));
    }
    validate_fetcher_rootfs_dir(branch_dir)?;
    let meta_bytes = read_file_no_follow(branch_dir, Path::new("oci-meta.json")).map_err(|e| {
        OciError::InvalidConfig(format!(
            "Fetcher Box did not produce readable oci-meta.json: {e}"
        ))
    })?;
    let meta: OciImageMeta = serde_json::from_slice(&meta_bytes)?;
    Ok((meta, ()))
}

/// Top-level convenience wrapper delegating to [`FetcherBoxHost::fetch_oci_via_microvm`].
pub fn fetch_oci_via_microvm<D: CoWDriver, R: FetcherBoxRunner>(
    host: &FetcherBoxHost,
    state: &mut StateManager<D>,
    runner: &R,
    req: &FetchMicrovmReq<'_>,
) -> Result<FetchedOciSnapshot, OciError> {
    host.fetch_oci_via_microvm(state, runner, req)
}

pub fn allocate_private_run_dir(base_dir: &Path, prefix: &str) -> Result<PathBuf, OciError> {
    let guard = create_private_run_dir(base_dir, prefix)?;
    let path = guard.path().to_path_buf();
    std::mem::forget(guard);
    Ok(path)
}

fn current_epoch_s() -> u64 {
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
