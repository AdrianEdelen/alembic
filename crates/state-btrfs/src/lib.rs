#![forbid(unsafe_code)]

pub mod diff;
pub mod driver;

use alembic_gatekeeper::persist::{
    AtomicFileLock, O_NOFOLLOW, atomic_write_json, fsync_dir, is_pid_alive, sweep_stale_tmps,
};
use alembic_gatekeeper::{HostPolicy, HostPolicyError, Integrity, Sensitivity, VolumeSpec};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub use alembic_gatekeeper::VolumeMode;
pub use diff::{
    BranchPatch, DiffEntry, DiffKind, ExportEvent, ImportStagingWriter, MAX_IMPORT_BYTES,
    MAX_IMPORT_ENTRIES, MAX_PATCH_FILE_BYTES, MAX_PATCH_TOTAL_BYTES, STREAM_CHUNK_BYTES,
    TransferLimits, copy_tree_safe, diff_trees, diff_trees_patch, find_hostile_entries,
    open_regular_nofollow, read_file_no_follow, read_file_no_follow_bounded,
    validate_rel_path_strict, walk_export_tree,
};

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);
use driver::fsync_tree;
pub use driver::{
    BtrfsDriver, CoWDriver, DirCopyDriver, MAX_TREE_DEPTH, build_btrfs_qgroup_destroy_args,
    build_btrfs_quota_args, build_btrfs_quota_enable_args, build_btrfs_quota_enable_simple_args,
    parse_subvol_id,
};

pub type Result<T> = std::result::Result<T, StateError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "holder", rename_all = "snake_case")]
pub enum Lease {
    None,
    Permanent(String),
    Maint(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchIntent {
    Discard,
    Commit,
    Maint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    pub name: String,
    pub mode: VolumeMode,
    pub head: String,
    pub lease: Lease,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub id: String,
    pub volume: String,
    pub parent: Option<String>,
    pub retained_conflict: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tainted: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Branch {
    pub id: String,
    pub volume: String,
    pub base: String,
    pub intent: BranchIntent,
    pub frozen: bool,
    pub sealed_snap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tainted: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub created_by_planner: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_session: Option<String>,
}

fn is_default_policy(p: &HostPolicy) -> bool {
    *p == HostPolicy::default()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub volumes: BTreeMap<String, Volume>,
    pub snapshots: BTreeMap<String, Snapshot>,
    pub branches: BTreeMap<String, Branch>,
    #[serde(default, skip_serializing_if = "is_default_policy")]
    pub policy: HostPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasConflict {
    pub volume: String,
    pub expected_base: String,
    pub actual_head: String,
    pub retained_snap: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupReport {
    pub dropped_branches: Vec<String>,
    pub released_leases: Vec<String>,
    pub removed_orphans: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusReport {
    pub volumes: Vec<Volume>,
    pub branches: Vec<Branch>,
    pub snapshots: Vec<Snapshot>,
}

#[derive(Debug)]
pub enum StateError {
    InvalidId(String),
    AlreadyExists(String),
    NotFound(String),
    PolicyViolation(String),
    LeaseConflict { volume: String, active: Lease },
    BranchInUse { branch_id: String, pid: u32 },
    CasConflict(CasConflict),
    Driver(String),
    Policy(HostPolicyError),
    Io(io::Error),
    Codec(serde_json::Error),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::InvalidId(id) => write!(f, "invalid identifier: {id:?}"),
            StateError::AlreadyExists(what) => write!(f, "already exists: {what}"),
            StateError::NotFound(what) => write!(f, "not found: {what}"),
            StateError::PolicyViolation(msg) => write!(f, "policy violation: {msg}"),
            StateError::LeaseConflict { volume, active } => {
                write!(f, "volume {volume:?} already holds lease {active:?}")
            }
            StateError::BranchInUse { branch_id, pid } => write!(
                f,
                "branch '{branch_id}' is currently mounted by live VM/process pid {pid}"
            ),
            StateError::CasConflict(c) => write!(
                f,
                "CAS conflict on {:?}: expected {:?}, actual {:?}; retained RO snapshot {:?}",
                c.volume, c.expected_base, c.actual_head, c.retained_snap
            ),
            StateError::Driver(msg) => write!(f, "CoW driver error: {msg}"),
            StateError::Policy(err) => write!(f, "host policy error: {err}"),
            StateError::Io(err) => write!(f, "I/O error: {err}"),
            StateError::Codec(err) => write!(f, "state serialization error: {err}"),
        }
    }
}

impl std::error::Error for StateError {}
impl From<HostPolicyError> for StateError {
    fn from(err: HostPolicyError) -> Self {
        StateError::Policy(err)
    }
}
impl From<io::Error> for StateError {
    fn from(err: io::Error) -> Self {
        StateError::Io(err)
    }
}
impl From<serde_json::Error> for StateError {
    fn from(err: serde_json::Error) -> Self {
        StateError::Codec(err)
    }
}

/// Layer 1 CoW State Manager.
pub struct StateManager<D: CoWDriver> {
    root: PathBuf,
    driver: D,
    catalog: Catalog,
    branch_quota_bytes: Option<u64>,
    import_limits: TransferLimits,
}

impl<D: CoWDriver> StateManager<D> {
    pub fn open(root: impl Into<PathBuf>, driver: D) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("snapshots"))?;
        fs::create_dir_all(root.join("branches"))?;
        fs::create_dir_all(root.join("staging"))?;
        let catalog = read_catalog(&root)?;
        Ok(Self {
            root,
            driver,
            catalog,
            branch_quota_bytes: None,
            import_limits: TransferLimits::default(),
        })
    }

    /// Configures an optional per-branch storage quota applied to every writable branch
    /// created by `branch_rw` / `branch_rw_with_intent`.
    pub fn set_branch_quota(&mut self, max_bytes: Option<u64>) {
        self.branch_quota_bytes = max_bytes;
    }

    /// Configures ceiling byte/entry limits for streamed volume imports and exports.
    pub fn set_import_limits(&mut self, limits: TransferLimits) {
        self.import_limits = limits;
    }

    pub fn import_limits(&self) -> TransferLimits {
        self.import_limits
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn snapshot_path(&self, snap_id: &str) -> PathBuf {
        self.root.join("snapshots").join(snap_id)
    }

    pub fn branch_path(&self, branch_id: &str) -> PathBuf {
        self.root.join("branches").join(branch_id)
    }

    /// Safely reads a regular file from a sealed snapshot without following any symlinks.
    pub fn read_snapshot_file(&self, snap_id: &str, rel_path: &Path) -> Result<Vec<u8>> {
        validate_id(snap_id)?;
        let catalog = read_catalog(&self.root)?;
        if !catalog.snapshots.contains_key(snap_id) {
            return Err(StateError::NotFound(format!("snapshot {snap_id}")));
        }
        Ok(read_file_no_follow(&self.snapshot_path(snap_id), rel_path)?)
    }

    /// Records a live VM/process PID holding `branch_id` mounted, blocking commit/seal/discard.
    pub fn attach_branch(&mut self, branch_id: &str, pid: u32) -> Result<()> {
        validate_id(branch_id)?;
        if pid == 0 {
            return Err(StateError::PolicyViolation(
                "attached pid must be non-zero".into(),
            ));
        }
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let branch = self
            .catalog
            .branches
            .get_mut(branch_id)
            .ok_or_else(|| StateError::NotFound(format!("branch {branch_id}")))?;
        if branch.frozen {
            return Err(StateError::PolicyViolation(format!(
                "branch {branch_id:?} is already sealed"
            )));
        }
        if let Some(existing_pid) = branch.attached_pid {
            if is_pid_alive(existing_pid) {
                return Err(StateError::BranchInUse {
                    branch_id: branch_id.to_string(),
                    pid: existing_pid,
                });
            }
            branch.attached_pid = None;
        }
        branch.attached_pid = Some(pid);
        self.persist()
    }

    /// Atomically transfers a branch attachment from `expected_pid` to `new_pid`
    /// (e.g. from the supervisor daemon PID to the spawned child VMM PID).
    pub fn transfer_branch_attachment(
        &mut self,
        branch_id: &str,
        expected_pid: u32,
        new_pid: u32,
    ) -> Result<()> {
        validate_id(branch_id)?;
        if expected_pid == 0 || new_pid == 0 {
            return Err(StateError::PolicyViolation(
                "attached pid must be non-zero".into(),
            ));
        }
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let branch = self
            .catalog
            .branches
            .get_mut(branch_id)
            .ok_or_else(|| StateError::NotFound(format!("branch {branch_id}")))?;
        if branch.frozen {
            return Err(StateError::PolicyViolation(format!(
                "branch {branch_id:?} is already sealed"
            )));
        }
        match branch.attached_pid {
            Some(pid) if pid == expected_pid => {
                branch.attached_pid = Some(new_pid);
                self.persist()
            }
            Some(pid) => Err(StateError::BranchInUse {
                branch_id: branch_id.to_string(),
                pid,
            }),
            None => Err(StateError::PolicyViolation(format!(
                "branch {branch_id:?} is not attached to pid {expected_pid}"
            ))),
        }
    }

    /// Clears the live VM/process attachment on `branch_id` so it may be sealed, committed, or discarded.
    pub fn detach_branch(&mut self, branch_id: &str) -> Result<()> {
        validate_id(branch_id)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let branch = self
            .catalog
            .branches
            .get_mut(branch_id)
            .ok_or_else(|| StateError::NotFound(format!("branch {branch_id}")))?;
        branch.attached_pid = None;
        self.persist()
    }

    /// Marks or clears the untrusted taint flag on `branch_id`, persisted atomically under `CatalogLock`.
    pub fn set_branch_tainted(&mut self, branch_id: &str, tainted: bool) -> Result<()> {
        validate_id(branch_id)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let branch = self
            .catalog
            .branches
            .get_mut(branch_id)
            .ok_or_else(|| StateError::NotFound(format!("branch {branch_id}")))?;
        branch.tainted = tainted;
        self.persist()
    }

    pub fn policy(&mut self) -> Result<HostPolicy> {
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        Ok(self.catalog.policy.clone())
    }

    pub fn update_policy<F>(&mut self, f: F) -> Result<HostPolicy>
    where
        F: FnOnce(&mut HostPolicy) -> std::result::Result<(), HostPolicyError>,
    {
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        f(&mut self.catalog.policy)?;
        self.catalog.policy.validate()?;
        let updated = self.catalog.policy.clone();
        self.persist()?;
        Ok(updated)
    }

    pub fn reconcile_policy(&mut self) -> Result<usize> {
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let added = reconcile_policy_locked(&mut self.catalog)?;
        if added > 0 {
            self.persist()?;
        }
        Ok(added)
    }

    /// Atomically rewinds `volume`'s `HEAD` pointer to an existing snapshot belonging to `volume`.
    /// Rejects volumes holding an active `Lease::Permanent` or `Lease::Maint` (fail closed).
    pub fn rewind_volume(&mut self, volume: &str, snapshot_id: &str) -> Result<Volume> {
        self.rewind_volume_inner(volume, snapshot_id, false)
    }

    /// Atomically rewinds `volume`'s `HEAD` and marks its policy `Untrusted` if `snapshot_id` is tainted.
    pub fn rewind_volume_with_policy(&mut self, volume: &str, snapshot_id: &str) -> Result<Volume> {
        self.rewind_volume_inner(volume, snapshot_id, true)
    }

    fn rewind_volume_inner(
        &mut self,
        volume: &str,
        snapshot_id: &str,
        sync_policy: bool,
    ) -> Result<Volume> {
        validate_id(volume)?;
        validate_id(snapshot_id)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;

        let existing = self.volume(volume)?.clone();
        if existing.lease != Lease::None {
            return Err(StateError::LeaseConflict {
                volume: volume.to_string(),
                active: existing.lease,
            });
        }

        let snap = self.snapshot(snapshot_id)?;
        if snap.volume != volume {
            return Err(StateError::PolicyViolation(format!(
                "snapshot {snapshot_id:?} belongs to {:?}, not {volume:?}",
                snap.volume
            )));
        }

        let snap_path = self.snapshot_path(snapshot_id);
        let dir_exists = fs::symlink_metadata(&snap_path)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false);
        if !dir_exists {
            return Err(StateError::NotFound(format!(
                "snapshot directory {}",
                snap_path.display()
            )));
        }

        let target_tainted = snap.tainted;
        if sync_policy && target_tainted {
            reconcile_policy_locked(&mut self.catalog)?;
            mark_policy_volume_untrusted(&mut self.catalog.policy, volume)?;
        }
        let vol_mut = self.volume_mut(volume)?;
        vol_mut.head = snapshot_id.to_string();
        let updated = vol_mut.clone();
        self.persist()?;
        Ok(updated)
    }

    /// Initializes a new volume with an empty sealed read-only initial snapshot.
    pub fn init_volume(&mut self, name: &str, mode: VolumeMode) -> Result<Volume> {
        self.init_volume_inner(name, mode, None)
    }

    /// Initializes a new volume and its `HostPolicy` entry in a single atomic `state.json` write.
    pub fn init_volume_with_policy(
        &mut self,
        name: &str,
        mode: VolumeMode,
        sensitivity: Sensitivity,
        integrity: Integrity,
    ) -> Result<Volume> {
        self.init_volume_inner(name, mode, Some((sensitivity, integrity)))
    }

    fn init_volume_inner(
        &mut self,
        name: &str,
        mode: VolumeMode,
        labels: Option<(Sensitivity, Integrity)>,
    ) -> Result<Volume> {
        validate_id(name)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        if self.catalog.volumes.contains_key(name) {
            return Err(StateError::AlreadyExists(format!("volume {name}")));
        }
        let init_snap = format!("{name}-s0");
        if self.catalog.snapshots.contains_key(&init_snap) {
            return Err(StateError::AlreadyExists(format!("snapshot {init_snap}")));
        }

        let snap_path = self.snapshot_path(&init_snap);
        self.driver.create_subvol(&snap_path)?;
        self.driver.seal_ro(&snap_path)?;
        fsync_dir(&self.root.join("snapshots"))?;

        let vol = Volume {
            name: name.to_string(),
            mode,
            head: init_snap.clone(),
            lease: Lease::None,
        };
        self.catalog.volumes.insert(name.to_string(), vol.clone());
        self.catalog.snapshots.insert(
            init_snap.clone(),
            Snapshot {
                id: init_snap,
                volume: name.to_string(),
                parent: None,
                retained_conflict: false,
                tainted: false,
            },
        );
        if let Some((sensitivity, integrity)) = labels {
            let spec = VolumeSpec {
                id: name.to_string(),
                mode,
                sensitivity,
                integrity,
            };
            if !self.catalog.policy.volumes.iter().any(|v| v.id == spec.id) {
                self.catalog.policy.upsert_volume(spec)?;
            }
            self.catalog.policy.validate()?;
        }
        self.persist()?;
        Ok(vol)
    }

    /// Acquires a permanent service RW lease (allowed strictly on `Exclusive` volumes).
    pub fn acquire_permanent_lease(&mut self, vol: &str, actor: &str) -> Result<()> {
        validate_id(vol)?;
        validate_id(actor)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let volume = self.volume_mut(vol)?;
        if volume.mode != VolumeMode::Exclusive {
            return Err(StateError::PolicyViolation(format!(
                "permanent RW lease disallowed on branchable volume {vol:?}"
            )));
        }
        if volume.lease != Lease::None {
            return Err(StateError::LeaseConflict {
                volume: vol.to_string(),
                active: volume.lease.clone(),
            });
        }
        volume.lease = Lease::Permanent(actor.to_string());
        self.persist()
    }

    /// Releases an active permanent service RW lease.
    pub fn release_permanent_lease(&mut self, vol: &str, actor: &str) -> Result<()> {
        validate_id(vol)?;
        validate_id(actor)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let volume = self.volume_mut(vol)?;
        if volume.lease != Lease::Permanent(actor.to_string()) {
            return Err(StateError::LeaseConflict {
                volume: vol.to_string(),
                active: volume.lease.clone(),
            });
        }
        volume.lease = Lease::None;
        self.persist()
    }

    /// Op 1: Creates an immutable read-only snapshot from the volume's current HEAD.
    pub fn snapshot_ro(&mut self, vol: &str, snap_id: &str) -> Result<PathBuf> {
        validate_id(vol)?;
        validate_id(snap_id)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let head = self.volume(vol)?.head.clone();
        if self.catalog.snapshots.contains_key(snap_id) {
            return Err(StateError::AlreadyExists(format!("snapshot {snap_id}")));
        }

        let dst = self.snapshot_path(snap_id);
        self.driver
            .snapshot(&self.snapshot_path(&head), &dst, true)?;
        fsync_dir(&self.root.join("snapshots"))?;

        self.catalog.snapshots.insert(
            snap_id.to_string(),
            Snapshot {
                id: snap_id.to_string(),
                volume: vol.to_string(),
                parent: Some(head),
                retained_conflict: false,
                tainted: false,
            },
        );
        self.persist()?;
        Ok(dst)
    }

    /// Op 2: Creates a private writable CoW clone from `base_snap` with `Commit` intent.
    /// Rejects `Exclusive` volumes (use `branch_rw_with_intent` with `Maint` or `Discard`).
    pub fn branch_rw(&mut self, vol: &str, base_snap: &str, branch_id: &str) -> Result<PathBuf> {
        self.branch_rw_with_intent(vol, base_snap, branch_id, BranchIntent::Commit)
    }

    /// Creates a writable CoW clone enforcing volume mode and lease invariants.
    pub fn branch_rw_with_intent(
        &mut self,
        vol: &str,
        base_snap: &str,
        branch_id: &str,
        intent: BranchIntent,
    ) -> Result<PathBuf> {
        self.branch_rw_with_meta(vol, base_snap, branch_id, intent, false, false)
    }

    /// Creates a writable CoW clone with `tainted` and `created_by_planner` persisted in one write.
    pub fn branch_rw_with_meta(
        &mut self,
        vol: &str,
        base_snap: &str,
        branch_id: &str,
        intent: BranchIntent,
        tainted: bool,
        created_by_planner: bool,
    ) -> Result<PathBuf> {
        self.branch_rw_with_owner(
            vol,
            base_snap,
            branch_id,
            intent,
            tainted,
            created_by_planner,
            None,
        )
    }

    /// Creates a writable CoW clone recording an optional owning planner session ID.
    #[allow(clippy::too_many_arguments)]
    pub fn branch_rw_with_owner(
        &mut self,
        vol: &str,
        base_snap: &str,
        branch_id: &str,
        intent: BranchIntent,
        tainted: bool,
        created_by_planner: bool,
        owner_session: Option<String>,
    ) -> Result<PathBuf> {
        validate_id(vol)?;
        validate_id(base_snap)?;
        validate_id(branch_id)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;

        let volume = self.volume(vol)?.clone();
        if self.catalog.branches.contains_key(branch_id) {
            return Err(StateError::AlreadyExists(format!("branch {branch_id}")));
        }
        let snap = self.snapshot(base_snap)?;
        if snap.volume != vol {
            return Err(StateError::PolicyViolation(format!(
                "snapshot {base_snap:?} belongs to {:?}, not {vol:?}",
                snap.volume
            )));
        }

        match (volume.mode, intent) {
            (VolumeMode::Exclusive, BranchIntent::Commit) => {
                return Err(StateError::PolicyViolation(format!(
                    "branch_commit is forbidden on exclusive volume {vol:?}"
                )));
            }
            (VolumeMode::Branchable, BranchIntent::Maint) => {
                return Err(StateError::PolicyViolation(format!(
                    "exclusive_maintenance is forbidden on branchable volume {vol:?}"
                )));
            }
            (VolumeMode::Branchable, BranchIntent::Commit) if volume.lease != Lease::None => {
                return Err(StateError::LeaseConflict {
                    volume: vol.to_string(),
                    active: volume.lease,
                });
            }
            (VolumeMode::Exclusive, BranchIntent::Maint) => {
                if volume.lease != Lease::None {
                    return Err(StateError::LeaseConflict {
                        volume: vol.to_string(),
                        active: volume.lease,
                    });
                }
                if volume.head != base_snap {
                    return Err(StateError::PolicyViolation(format!(
                        "maintenance branch on {vol:?} must base on head {:?}, not {base_snap:?}",
                        volume.head
                    )));
                }
            }
            _ => {}
        }

        let dst = self.branch_path(branch_id);
        self.driver
            .snapshot(&self.snapshot_path(base_snap), &dst, false)?;
        if let Some(limit_bytes) = self.branch_quota_bytes
            && let Err(err) = self
                .driver
                .enable_quota(&self.root)
                .and_then(|()| self.driver.set_subvol_quota(&dst, limit_bytes))
        {
            let _ = self.driver.delete_subvol(&self.root, &dst);
            return Err(err);
        }
        fsync_dir(&self.root.join("branches"))?;

        if intent == BranchIntent::Maint {
            self.volume_mut(vol)?.lease = Lease::Maint(branch_id.to_string());
        }
        self.catalog.branches.insert(
            branch_id.to_string(),
            Branch {
                id: branch_id.to_string(),
                volume: vol.to_string(),
                base: base_snap.to_string(),
                intent,
                frozen: false,
                sealed_snap: None,
                attached_pid: None,
                tainted,
                created_by_planner,
                owner_session,
            },
        );
        self.persist()?;
        Ok(dst)
    }

    /// Op 3: Flushes (`fsync`) and seals a writable branch read-only as `new_snap_id`.
    pub fn seal_ro(&mut self, branch_id: &str, new_snap_id: &str) -> Result<PathBuf> {
        validate_id(branch_id)?;
        validate_id(new_snap_id)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        self.seal_ro_locked(branch_id, new_snap_id)
    }

    /// Seals `branch_id` into an immutable, retained RO snapshot (`new_snap_id`) and removes the
    /// branch record without advancing the volume's `HEAD` (used for content-addressed RO caches
    /// so multiple independent layer chains survive `cleanup_uncommitted` without CAS collisions).
    pub fn seal_branch_retained(&mut self, branch_id: &str, new_snap_id: &str) -> Result<PathBuf> {
        validate_id(branch_id)?;
        validate_id(new_snap_id)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let dst = self.seal_ro_locked(branch_id, new_snap_id)?;
        if let Some(snap) = self.catalog.snapshots.get_mut(new_snap_id) {
            snap.retained_conflict = true;
            snap.tainted = true;
        }
        self.catalog.branches.remove(branch_id);
        self.persist()?;
        Ok(dst)
    }

    fn seal_ro_locked(&mut self, branch_id: &str, new_snap_id: &str) -> Result<PathBuf> {
        let branch = self.branch(branch_id)?.clone();
        if let Some(pid) = branch.attached_pid {
            if is_pid_alive(pid) {
                return Err(StateError::BranchInUse {
                    branch_id: branch_id.to_string(),
                    pid,
                });
            }
            if let Some(b) = self.catalog.branches.get_mut(branch_id) {
                b.attached_pid = None;
            }
        }
        if branch.frozen {
            return Err(StateError::PolicyViolation(format!(
                "branch {branch_id:?} is already sealed"
            )));
        }
        if self.catalog.snapshots.contains_key(new_snap_id) {
            return Err(StateError::AlreadyExists(format!("snapshot {new_snap_id}")));
        }

        let src = self.branch_path(branch_id);
        let hostile = find_hostile_entries(&src)?;
        if !hostile.is_empty() {
            return Err(StateError::PolicyViolation(format!(
                "refusing to seal branch {branch_id:?} with hostile entries: {}",
                hostile.join(", ")
            )));
        }
        let dst = self.snapshot_path(new_snap_id);
        fsync_tree(&src)?;
        fs::rename(&src, &dst)?;
        self.driver.seal_ro(&dst)?;
        fsync_dir(&self.root.join("branches"))?;
        fsync_dir(&self.root.join("snapshots"))?;

        if let Some(b) = self.catalog.branches.get_mut(branch_id) {
            b.frozen = true;
            b.sealed_snap = Some(new_snap_id.to_string());
        }
        self.catalog.snapshots.insert(
            new_snap_id.to_string(),
            Snapshot {
                id: new_snap_id.to_string(),
                volume: branch.volume,
                parent: Some(branch.base),
                retained_conflict: false,
                tainted: branch.tainted,
            },
        );
        self.persist()?;
        Ok(dst)
    }

    /// Op 4: Pure host-side recursive diff between two snapshots.
    pub fn diff(&mut self, base_snap: &str, target_snap: &str) -> Result<Vec<DiffEntry>> {
        validate_id(base_snap)?;
        validate_id(target_snap)?;
        self.reload()?;
        self.snapshot(base_snap)?;
        self.snapshot(target_snap)?;
        Ok(diff_trees(
            &self.snapshot_path(base_snap),
            &self.snapshot_path(target_snap),
        )?)
    }

    /// Safely imports a host directory into a new sealed RO snapshot and advances `vol`'s HEAD.
    /// Rejects relative/symlinked roots, escaping symlinks, special files, and setuid/setgid entries.
    pub fn import_dir(&mut self, vol: &str, host_dir: &Path) -> Result<String> {
        validate_id(vol)?;
        if !host_dir.is_absolute() {
            return Err(StateError::PolicyViolation(format!(
                "import_dir requires an absolute path, got {}",
                host_dir.display()
            )));
        }
        let src_meta = fs::symlink_metadata(host_dir)?;
        if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
            return Err(StateError::PolicyViolation(format!(
                "import_dir requires a real directory (symlinks rejected): {}",
                host_dir.display()
            )));
        }
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let volume = self.volume(vol)?.clone();
        if volume.lease != Lease::None {
            return Err(StateError::LeaseConflict {
                volume: vol.to_string(),
                active: volume.lease,
            });
        }

        let snap_id = self.next_snap_id(vol, "import");
        let dst = self.snapshot_path(&snap_id);
        self.driver.create_subvol(&dst)?;
        if let Err(err) = copy_tree_safe(host_dir, &dst) {
            let _ = self.driver.delete_subvol(&self.root, &dst);
            return Err(match err.kind() {
                io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
                    StateError::PolicyViolation(err.to_string())
                }
                _ => StateError::Io(err),
            });
        }
        if let Err(err) = fsync_tree(&dst)
            .map_err(StateError::Io)
            .and_then(|()| self.driver.seal_ro(&dst))
            .and_then(|()| fsync_dir(&self.root.join("snapshots")).map_err(StateError::Io))
        {
            let _ = self.driver.delete_subvol(&self.root, &dst);
            return Err(err);
        }

        self.catalog.snapshots.insert(
            snap_id.clone(),
            Snapshot {
                id: snap_id.clone(),
                volume: vol.to_string(),
                parent: Some(volume.head),
                retained_conflict: false,
                tainted: false,
            },
        );
        self.volume_mut(vol)?.head = snap_id.clone();
        self.persist()?;
        Ok(snap_id)
    }

    /// Allocates a fresh writable staging subvolume under `<root>/staging/` for a streamed import.
    pub fn prepare_import_staging(&mut self, vol: &str) -> Result<PathBuf> {
        validate_id(vol)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let volume = self.volume(vol)?;
        if volume.lease != Lease::None {
            return Err(StateError::LeaseConflict {
                volume: vol.to_string(),
                active: volume.lease.clone(),
            });
        }
        let staging_root = self.root.join("staging");
        fs::create_dir_all(&staging_root)?;
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() % 1_000_000_000);
        let path = staging_root.join(format!("imp-{}-{ms}-{seq}", std::process::id()));
        self.driver.create_subvol(&path)?;
        fsync_dir(&staging_root)?;
        Ok(path)
    }

    /// Deletes a previously prepared staging subvolume under `<root>/staging/` if still present.
    pub fn abort_import_staging(&self, staging_path: &Path) -> Result<()> {
        let staging_root = self.root.join("staging");
        if staging_path.parent() != Some(staging_root.as_path()) {
            return Err(StateError::PolicyViolation(format!(
                "refusing to abort path outside staging dir: {}",
                staging_path.display()
            )));
        }
        if fs::symlink_metadata(staging_path).is_ok() {
            self.driver.delete_subvol(&self.root, staging_path)?;
            let _ = fsync_dir(&staging_root);
        }
        Ok(())
    }

    /// Verifies and seals a populated staging subvolume as a new RO snapshot and advances `vol`'s HEAD.
    /// Deletes `staging_path` on any error.
    pub fn commit_import_staging(&mut self, vol: &str, staging_path: &Path) -> Result<String> {
        let res = (|| -> Result<String> {
            validate_id(vol)?;
            let staging_root = self.root.join("staging");
            if staging_path.parent() != Some(staging_root.as_path()) {
                return Err(StateError::PolicyViolation(format!(
                    "staging path outside staging dir: {}",
                    staging_path.display()
                )));
            }
            let _lock = CatalogLock::acquire(&self.root)?;
            self.reload()?;
            let volume = self.volume(vol)?.clone();
            if volume.lease != Lease::None {
                return Err(StateError::LeaseConflict {
                    volume: vol.to_string(),
                    active: volume.lease,
                });
            }
            let hostile = find_hostile_entries(staging_path)?;
            if !hostile.is_empty() {
                return Err(StateError::PolicyViolation(format!(
                    "refusing to commit staged import with hostile entries: {}",
                    hostile.join(", ")
                )));
            }
            let snap_id = self.next_snap_id(vol, "import");
            let dst = self.snapshot_path(&snap_id);
            fsync_tree(staging_path)?;
            fs::rename(staging_path, &dst)?;
            if let Err(err) = self
                .driver
                .seal_ro(&dst)
                .and_then(|()| fsync_dir(&self.root.join("snapshots")).map_err(StateError::Io))
                .and_then(|()| fsync_dir(&staging_root).map_err(StateError::Io))
            {
                let _ = self.driver.delete_subvol(&self.root, &dst);
                return Err(err);
            }
            self.catalog.snapshots.insert(
                snap_id.clone(),
                Snapshot {
                    id: snap_id.clone(),
                    volume: vol.to_string(),
                    parent: Some(volume.head),
                    retained_conflict: false,
                    tainted: false,
                },
            );
            self.volume_mut(vol)?.head = snap_id.clone();
            self.persist()?;
            Ok(snap_id)
        })();
        if res.is_err() {
            let _ = self.abort_import_staging(staging_path);
        }
        res
    }

    /// Resolve a snapshot ID and directory path for host-side export (defaulting to volume HEAD).
    pub fn resolve_export_snapshot(
        &mut self,
        vol: &str,
        snapshot: Option<&str>,
    ) -> Result<(String, PathBuf)> {
        validate_id(vol)?;
        if let Some(s) = snapshot {
            validate_id(s)?;
        }
        self.reload()?;
        let volume = self.volume(vol)?;
        let snap_id = snapshot.unwrap_or(&volume.head).to_string();
        let snap = self.snapshot(&snap_id)?;
        if snap.volume != vol {
            return Err(StateError::PolicyViolation(format!(
                "snapshot {snap_id:?} belongs to {:?}, not {vol:?}",
                snap.volume
            )));
        }
        let path = self.snapshot_path(&snap_id);
        if !fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
        {
            return Err(StateError::NotFound(format!(
                "snapshot directory {}",
                path.display()
            )));
        }
        Ok((snap_id, path))
    }

    /// Diffs a branch (writable or sealed) against its base snapshot.
    pub fn diff_branch(&mut self, vol: &str, branch_id: &str) -> Result<Vec<DiffEntry>> {
        validate_id(vol)?;
        validate_id(branch_id)?;
        self.reload()?;
        let branch = self.branch(branch_id)?;
        if branch.volume != vol {
            return Err(StateError::PolicyViolation(format!(
                "branch {branch_id:?} belongs to {:?}, not {vol:?}",
                branch.volume
            )));
        }
        let target_path = match &branch.sealed_snap {
            Some(snap) => self.snapshot_path(snap),
            None => self.branch_path(branch_id),
        };
        Ok(diff_trees(&self.snapshot_path(&branch.base), &target_path)?)
    }

    /// Computes a bounded unified text diff for `branch_id` against its base snapshot.
    /// Fails closed if the branch is mounted by a live process or contains hostile entries.
    pub fn diff_branch_patch(&mut self, branch_id: &str) -> Result<BranchPatch> {
        validate_id(branch_id)?;
        self.reload()?;
        let branch = self.branch(branch_id)?.clone();
        if let Some(pid) = branch.attached_pid
            && is_pid_alive(pid)
        {
            return Err(StateError::BranchInUse {
                branch_id: branch_id.to_string(),
                pid,
            });
        }
        let base_path = self.snapshot_path(&branch.base);
        let target_path = match &branch.sealed_snap {
            Some(snap) => self.snapshot_path(snap),
            None => self.branch_path(branch_id),
        };
        let hostile = find_hostile_entries(&target_path)?;
        if !hostile.is_empty() {
            return Err(StateError::PolicyViolation(format!(
                "refusing to diff branch {branch_id:?} with hostile entries: {}",
                hostile.join(", ")
            )));
        }
        let (entries, patch, truncated) = diff_trees_patch(&base_path, &target_path)?;
        Ok(BranchPatch {
            volume: branch.volume,
            branch_id: branch.id,
            entries,
            patch,
            truncated,
        })
    }

    /// Op 5: Atomic Compare-And-Swap on `vol.head`.
    /// On CAS conflict, retains `new_snap` as a sealed RO snapshot for inspection.
    pub fn cas_head(&mut self, vol: &str, expected_base: &str, new_snap: &str) -> Result<()> {
        validate_id(vol)?;
        validate_id(expected_base)?;
        validate_id(new_snap)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        self.cas_head_locked(vol, expected_base, new_snap, false)
    }

    fn cas_head_locked(
        &mut self,
        vol: &str,
        expected_base: &str,
        new_snap: &str,
        taint_policy: bool,
    ) -> Result<()> {
        let volume = self.volume(vol)?.clone();
        let snap = self.snapshot(new_snap)?;
        if snap.volume != vol {
            return Err(StateError::PolicyViolation(format!(
                "snapshot {new_snap:?} belongs to {:?}, not {vol:?}",
                snap.volume
            )));
        }

        let owning_branch = self
            .catalog
            .branches
            .values()
            .find(|b| b.sealed_snap.as_deref() == Some(new_snap))
            .cloned();

        validate_cas_commit(&volume, expected_base, owning_branch.as_ref())?;

        if volume.head != expected_base {
            if let Some(s) = self.catalog.snapshots.get_mut(new_snap) {
                s.retained_conflict = true;
                if let Some(ref b) = owning_branch {
                    s.tainted |= b.tainted;
                }
            }
            if let Some(ref b) = owning_branch {
                self.catalog.branches.remove(&b.id);
            }
            self.persist()?;
            return Err(StateError::CasConflict(CasConflict {
                volume: vol.to_string(),
                expected_base: expected_base.to_string(),
                actual_head: volume.head,
                retained_snap: new_snap.to_string(),
            }));
        }

        if let Some(ref b) = owning_branch
            && let Some(s) = self.catalog.snapshots.get_mut(new_snap)
        {
            s.tainted |= b.tainted;
        }
        let v = self.volume_mut(vol)?;
        v.head = new_snap.to_string();
        if let Some(ref b) = owning_branch {
            if v.lease == Lease::Maint(b.id.clone()) {
                v.lease = Lease::None;
            }
            self.catalog.branches.remove(&b.id);
        }
        if taint_policy {
            reconcile_policy_locked(&mut self.catalog)?;
            mark_policy_volume_untrusted(&mut self.catalog.policy, vol)?;
        }
        self.persist()
    }

    /// Seals a branch RO and atomically commits it via `cas_head` under a single `CatalogLock`.
    pub fn commit_branch(&mut self, vol: &str, branch_id: &str) -> Result<String> {
        let (snap_id, _) = self.commit_branch_inner(vol, branch_id, false, false)?;
        Ok(snap_id)
    }

    /// Seals a branch RO, updates `HostPolicy` taint if needed, and commits `HEAD` in one atomic write.
    pub fn commit_branch_with_policy(
        &mut self,
        vol: &str,
        branch_id: &str,
        declassify: bool,
    ) -> Result<(String, bool)> {
        self.commit_branch_inner(vol, branch_id, true, declassify)
    }

    fn commit_branch_inner(
        &mut self,
        vol: &str,
        branch_id: &str,
        sync_policy: bool,
        declassify: bool,
    ) -> Result<(String, bool)> {
        validate_id(vol)?;
        validate_id(branch_id)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;

        let branch = self.branch(branch_id)?.clone();
        if branch.volume != vol {
            return Err(StateError::PolicyViolation(format!(
                "branch {branch_id:?} belongs to {:?}, not {vol:?}",
                branch.volume
            )));
        }
        if let Some(pid) = branch.attached_pid {
            if is_pid_alive(pid) {
                return Err(StateError::BranchInUse {
                    branch_id: branch_id.to_string(),
                    pid,
                });
            }
            if let Some(b) = self.catalog.branches.get_mut(branch_id) {
                b.attached_pid = None;
            }
            self.persist()?;
        }
        if branch.intent == BranchIntent::Discard {
            return Err(StateError::PolicyViolation(format!(
                "fork_discard branch {branch_id:?} cannot commit"
            )));
        }

        let tainted = sync_policy && branch.tainted && !declassify;
        let snap_id = match branch.sealed_snap {
            Some(id) => id,
            None => {
                let candidate = self.next_snap_id(vol, branch_id);
                self.seal_ro_locked(branch_id, &candidate)?;
                candidate
            }
        };
        self.cas_head_locked(vol, &branch.base, &snap_id, tainted)?;
        Ok((snap_id, tainted))
    }

    /// Discards an uncommitted branch and releases any maintenance lease with zero drift.
    pub fn discard_branch(&mut self, branch_id: &str) -> Result<()> {
        validate_id(branch_id)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;

        let existing = self.branch(branch_id)?;
        if let Some(pid) = existing.attached_pid
            && is_pid_alive(pid)
        {
            return Err(StateError::BranchInUse {
                branch_id: branch_id.to_string(),
                pid,
            });
        }

        let branch = self
            .catalog
            .branches
            .remove(branch_id)
            .ok_or_else(|| StateError::NotFound(format!("branch {branch_id}")))?;

        let branch_dir = self.branch_path(branch_id);
        if branch_dir.exists() {
            self.driver.delete_subvol(&self.root, &branch_dir)?;
            fsync_dir(&self.root.join("branches"))?;
        }

        if let Some(ref snap_id) = branch.sealed_snap
            && !self.is_head(snap_id)
        {
            let snap_dir = self.snapshot_path(snap_id);
            if snap_dir.exists() {
                self.driver.delete_subvol(&self.root, &snap_dir)?;
                fsync_dir(&self.root.join("snapshots"))?;
            }
            self.catalog.snapshots.remove(snap_id);
        }

        if let Some(vol) = self.catalog.volumes.get_mut(&branch.volume)
            && vol.lease == Lease::Maint(branch_id.to_string())
        {
            vol.lease = Lease::None;
        }

        self.persist()
    }

    /// Cold-boot recovery: drops all uncommitted branches, orphan dirs, and stale leases
    /// while leaving every volume's `HEAD` and retained conflict snapshots intact.
    /// Matches `proofs/StateMachine.lean`'s `cleanupUncommitted` transition 1:1.
    pub fn cleanup_uncommitted(&mut self) -> Result<CleanupReport> {
        self.cleanup_uncommitted_inner(false)
    }

    /// Restart-safe recovery for live hosts (`systemd Restart=on-failure`): identical to
    /// [`cleanup_uncommitted`] except branches held by a live `attached_pid` (and their
    /// volumes' leases) are preserved.
    pub fn cleanup_dead_uncommitted(&mut self) -> Result<CleanupReport> {
        self.cleanup_uncommitted_inner(true)
    }

    fn cleanup_uncommitted_inner(&mut self, preserve_live_pids: bool) -> Result<CleanupReport> {
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;

        let _ = sweep_stale_tmps(&self.root, "state.json");
        let bare_tmp = self.root.join("state.json.tmp");
        if bare_tmp.exists() {
            let _ = fs::remove_file(&bare_tmp);
        }

        let mut dropped_branches = Vec::new();
        let mut live_branches: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut live_volumes: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let branches: Vec<Branch> = self.catalog.branches.values().cloned().collect();
        for branch in branches {
            if preserve_live_pids
                && let Some(pid) = branch.attached_pid
                && is_pid_alive(pid)
            {
                live_branches.insert(branch.id.clone());
                live_volumes.insert(branch.volume.clone());
                continue;
            }
            let branch_dir = self.branch_path(&branch.id);
            if branch_dir.exists() {
                self.driver.delete_subvol(&self.root, &branch_dir)?;
            }
            if let Some(ref snap_id) = branch.sealed_snap {
                let retained = self
                    .catalog
                    .snapshots
                    .get(snap_id)
                    .map(|s| s.retained_conflict)
                    .unwrap_or(false);
                if !self.is_head(snap_id) && !retained {
                    let snap_dir = self.snapshot_path(snap_id);
                    if snap_dir.exists() {
                        self.driver.delete_subvol(&self.root, &snap_dir)?;
                    }
                    self.catalog.snapshots.remove(snap_id);
                }
            }
            self.catalog.branches.remove(&branch.id);
            dropped_branches.push(branch.id);
        }

        let mut removed_orphans = Vec::new();
        self.reap_orphans(&self.root.join("branches"), &mut removed_orphans, |name| {
            !live_branches.contains(name)
        })?;
        let known_snaps = self.catalog.snapshots.clone();
        self.reap_orphans(&self.root.join("snapshots"), &mut removed_orphans, |name| {
            !known_snaps.contains_key(name)
        })?;
        self.reap_orphans(&self.root.join("staging"), &mut removed_orphans, |_| true)?;
        removed_orphans.sort();

        let mut released_leases = Vec::new();
        for vol in self.catalog.volumes.values_mut() {
            if vol.lease != Lease::None && !live_volumes.contains(&vol.name) {
                vol.lease = Lease::None;
                released_leases.push(vol.name.clone());
            }
        }

        self.persist()?;
        Ok(CleanupReport {
            dropped_branches,
            released_leases,
            removed_orphans,
        })
    }

    pub fn status(&mut self) -> Result<StatusReport> {
        self.reload()?;
        Ok(StatusReport {
            volumes: self.catalog.volumes.values().cloned().collect(),
            branches: self.catalog.branches.values().cloned().collect(),
            snapshots: self.catalog.snapshots.values().cloned().collect(),
        })
    }

    fn reap_orphans<F>(&self, dir: &Path, removed: &mut Vec<String>, is_orphan: F) -> Result<()>
    where
        F: Fn(&str) -> bool,
    {
        if !dir.exists() {
            return Ok(());
        }
        let mut changed = false;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_orphan(&name) {
                let path = entry.path();
                if fs::symlink_metadata(&path)?.file_type().is_dir() {
                    self.driver.delete_subvol(&self.root, &path)?;
                } else {
                    fs::remove_file(&path)?;
                }
                removed.push(name);
                changed = true;
            }
        }
        if changed {
            fsync_dir(dir)?;
        }
        Ok(())
    }

    fn volume(&self, vol: &str) -> Result<&Volume> {
        self.catalog
            .volumes
            .get(vol)
            .ok_or_else(|| StateError::NotFound(format!("volume {vol}")))
    }

    fn volume_mut(&mut self, vol: &str) -> Result<&mut Volume> {
        self.catalog
            .volumes
            .get_mut(vol)
            .ok_or_else(|| StateError::NotFound(format!("volume {vol}")))
    }

    fn snapshot(&self, snap_id: &str) -> Result<&Snapshot> {
        self.catalog
            .snapshots
            .get(snap_id)
            .ok_or_else(|| StateError::NotFound(format!("snapshot {snap_id}")))
    }

    fn branch(&self, branch_id: &str) -> Result<&Branch> {
        self.catalog
            .branches
            .get(branch_id)
            .ok_or_else(|| StateError::NotFound(format!("branch {branch_id}")))
    }

    fn is_head(&self, snap_id: &str) -> bool {
        self.catalog.volumes.values().any(|v| v.head == snap_id)
    }

    fn next_snap_id(&self, vol: &str, branch_id: &str) -> String {
        let base = format!("{vol}-{branch_id}");
        if !self.catalog.snapshots.contains_key(&base) {
            return base;
        }
        for n in 1u64.. {
            let candidate = format!("{base}-{n}");
            if !self.catalog.snapshots.contains_key(&candidate) {
                return candidate;
            }
        }
        base
    }

    fn reload(&mut self) -> Result<()> {
        self.catalog = read_catalog(&self.root)?;
        Ok(())
    }

    fn persist(&self) -> Result<()> {
        write_catalog_atomic(&self.root, &self.catalog)
    }
}

fn validate_cas_commit(
    volume: &Volume,
    expected_base: &str,
    owning_branch: Option<&Branch>,
) -> Result<()> {
    match owning_branch {
        Some(b) => {
            if b.volume != volume.name || !b.frozen {
                return Err(StateError::PolicyViolation(format!(
                    "branch {:?} is not frozen for {:?}",
                    b.id, volume.name
                )));
            }
            if b.base != expected_base {
                return Err(StateError::PolicyViolation(format!(
                    "branch {:?} base {:?} does not match expected_base {expected_base:?}",
                    b.id, b.base
                )));
            }
            match (volume.mode, b.intent) {
                (_, BranchIntent::Discard) => Err(StateError::PolicyViolation(format!(
                    "fork_discard branch {:?} cannot commit",
                    b.id
                ))),
                (VolumeMode::Exclusive, BranchIntent::Maint) => {
                    if volume.lease != Lease::Maint(b.id.clone()) {
                        return Err(StateError::LeaseConflict {
                            volume: volume.name.clone(),
                            active: volume.lease.clone(),
                        });
                    }
                    Ok(())
                }
                (VolumeMode::Branchable, BranchIntent::Commit) => {
                    if volume.lease != Lease::None {
                        return Err(StateError::LeaseConflict {
                            volume: volume.name.clone(),
                            active: volume.lease.clone(),
                        });
                    }
                    Ok(())
                }
                _ => Err(StateError::PolicyViolation(format!(
                    "branch {:?} intent {:?} incompatible with {:?}",
                    b.id, b.intent, volume.mode
                ))),
            }
        }
        None if volume.mode == VolumeMode::Exclusive => Err(StateError::PolicyViolation(format!(
            "exclusive volume {:?} requires an active maintenance lease to commit",
            volume.name
        ))),
        None => Ok(()),
    }
}

fn validate_id(id: &str) -> Result<()> {
    alembic_gatekeeper::validate_id(id).map_err(|_| StateError::InvalidId(id.to_string()))
}

fn reconcile_policy_locked(catalog: &mut Catalog) -> Result<usize> {
    let missing: Vec<VolumeSpec> = catalog
        .volumes
        .values()
        .filter(|live_vol| !catalog.policy.volumes.iter().any(|v| v.id == live_vol.name))
        .map(|live_vol| VolumeSpec {
            id: live_vol.name.clone(),
            mode: live_vol.mode,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Untrusted,
        })
        .collect();
    let mut added = 0usize;
    for spec in missing {
        catalog.policy.upsert_volume(spec)?;
        added += 1;
    }
    if added > 0 {
        catalog.policy.validate()?;
    }
    Ok(added)
}

fn mark_policy_volume_untrusted(policy: &mut HostPolicy, volume: &str) -> Result<()> {
    let sensitivity = policy
        .volumes
        .iter()
        .find(|v| v.id == volume)
        .map(|v| v.sensitivity)
        .ok_or_else(|| HostPolicyError::UnknownVolume(volume.to_owned()))?;
    policy.set_volume_labels(volume, sensitivity, Integrity::Untrusted)?;
    policy.validate()?;
    Ok(())
}

fn dir_has_entries(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .is_some_and(|mut it| it.next().is_some())
}

fn read_catalog(root: &Path) -> Result<Catalog> {
    let path = root.join("state.json");
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if dir_has_entries(&root.join("snapshots")) || dir_has_entries(&root.join("branches")) {
                return Err(StateError::PolicyViolation(
                    "state.json is missing while snapshots/ or branches/ is non-empty; refusing to start with empty catalog to prevent data loss"
                        .into(),
                ));
            }
            return Ok(Catalog::default());
        }
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.file_type().is_file() {
        return Err(StateError::PolicyViolation(
            "state.json must be a regular file (symlink/special file rejected)".into(),
        ));
    }
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;
    let catalog: Catalog = serde_json::from_slice(&raw)?;
    catalog.policy.validate()?;
    Ok(catalog)
}

struct CatalogLock;

impl CatalogLock {
    fn acquire(root: &Path) -> Result<AtomicFileLock> {
        Ok(AtomicFileLock::acquire(&root.join("state.lock"))?)
    }
}

fn write_catalog_atomic(root: &Path, catalog: &Catalog) -> Result<()> {
    Ok(atomic_write_json(&root.join("state.json"), catalog)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "alembic-state-test-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TestDir {
        type Target = Path;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl AsRef<Path> for TestDir {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    impl AsRef<std::ffi::OsStr> for TestDir {
        fn as_ref(&self) -> &std::ffi::OsStr {
            self.0.as_os_str()
        }
    }

    fn temp_dir(label: &str) -> TestDir {
        TestDir::new(label)
    }

    #[test]
    fn dead_attached_pid_auto_clears_on_attach_commit_and_discard() {
        let root = temp_dir("dead-pid");
        let mut mgr = StateManager::open(&root, DirCopyDriver).unwrap();
        mgr.init_volume("repo", VolumeMode::Branchable).unwrap();

        let b1 = mgr.branch_rw("repo", "repo-s0", "b1").unwrap();
        fs::write(b1.join("f.txt"), b"data").unwrap();
        // Attach a dead PID (definitely nonexistent in /proc).
        mgr.attach_branch("b1", 99_999_999).unwrap();

        // Live PID still blocks, dead PID auto-clears on re-attach.
        mgr.attach_branch("b1", std::process::id()).unwrap();
        assert!(matches!(
            mgr.commit_branch("repo", "b1"),
            Err(StateError::BranchInUse { .. })
        ));
        mgr.detach_branch("b1").unwrap();

        // Re-attach dead PID and verify commit_branch auto-clears and succeeds.
        mgr.attach_branch("b1", 99_999_999).unwrap();
        let snap = mgr.commit_branch("repo", "b1").unwrap();
        assert!(!snap.is_empty());

        // Verify discard_branch also auto-clears a dead PID.
        mgr.branch_rw("repo", &snap, "b2").unwrap();
        mgr.attach_branch("b2", 99_999_999).unwrap();
        mgr.discard_branch("b2").unwrap();

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tainted_branch_propagates_to_normal_and_conflict_snapshots() {
        let root = temp_dir("taint-snap");
        let mut mgr = StateManager::open(&root, DirCopyDriver).unwrap();
        mgr.init_volume("repo", VolumeMode::Branchable).unwrap();

        mgr.branch_rw("repo", "repo-s0", "b-clean").unwrap();
        mgr.branch_rw("repo", "repo-s0", "b-taint").unwrap();
        mgr.set_branch_tainted("b-taint", true).unwrap();

        // Normal commit of tainted branch produces tainted snapshot.
        let s1 = mgr.commit_branch("repo", "b-taint").unwrap();
        let status = mgr.status().unwrap();
        assert!(
            status
                .snapshots
                .iter()
                .find(|s| s.id == s1)
                .unwrap()
                .tainted
        );

        // Create second tainted branch on stale base `repo-s0` (HEAD is now `s1`) to trigger CAS conflict.
        mgr.branch_rw("repo", "repo-s0", "b-conflict").unwrap();
        mgr.set_branch_tainted("b-conflict", true).unwrap();
        let conflict = mgr.commit_branch("repo", "b-conflict").unwrap_err();
        let retained_snap = match conflict {
            StateError::CasConflict(c) => c.retained_snap,
            other => panic!("expected CasConflict, got {other:?}"),
        };
        let status2 = mgr.status().unwrap();
        let snap = status2
            .snapshots
            .iter()
            .find(|s| s.id == retained_snap)
            .unwrap();
        assert!(snap.retained_conflict);
        assert!(
            snap.tainted,
            "retained conflict snapshot from tainted branch must carry tainted=true"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn zero_byte_stale_catalog_lock_recovers_after_timeout() {
        let root = temp_dir("zero-byte-lock");
        let mut mgr = StateManager::open(&root, DirCopyDriver).unwrap();
        mgr.init_volume("v", VolumeMode::Branchable).unwrap();

        let lock_path = root.join("state.lock");
        fs::write(&lock_path, b"").unwrap();

        mgr.snapshot_ro("v", "v-s1").unwrap();
        assert!(lock_path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn import_dir_and_diff_branch_patch_enforce_safety() {
        let root = temp_dir("import-patch");
        let seed = temp_dir("import-seed");
        fs::write(seed.join("readme.md"), "line 1\nline 2\n").unwrap();
        let mut mgr = StateManager::open(&root, DirCopyDriver).unwrap();
        mgr.init_volume("repo", VolumeMode::Branchable).unwrap();

        let snap = mgr.import_dir("repo", &seed).unwrap();
        assert_eq!(
            mgr.read_snapshot_file(&snap, Path::new("readme.md"))
                .unwrap(),
            b"line 1\nline 2\n"
        );
        let status = mgr.status().unwrap();
        assert_eq!(status.volumes[0].head, snap);

        // Hostile import fails closed without advancing HEAD or leaking snapshot dirs.
        let bad_seed = temp_dir("import-bad-seed");
        std::os::unix::fs::symlink("/etc/passwd", bad_seed.join("evil")).unwrap();
        assert!(matches!(
            mgr.import_dir("repo", &bad_seed),
            Err(StateError::PolicyViolation(_))
        ));
        assert_eq!(mgr.status().unwrap().volumes[0].head, snap);

        // Relative import rejected.
        assert!(matches!(
            mgr.import_dir("repo", Path::new("relative")),
            Err(StateError::PolicyViolation(_))
        ));

        // Branch + unified patch.
        let br = mgr.branch_rw("repo", &snap, "b1").unwrap();
        fs::write(br.join("readme.md"), "line 1\nline two\nline 3\n").unwrap();
        let bp = mgr.diff_branch_patch("b1").unwrap();
        assert_eq!(bp.volume, "repo");
        assert_eq!(bp.branch_id, "b1");
        assert!(!bp.truncated);
        assert!(bp.patch.contains("-line 2"));
        assert!(bp.patch.contains("+line two"));

        // Hostile symlink inside branch fails diff_branch_patch closed.
        std::os::unix::fs::symlink("../../etc/shadow", br.join("escape")).unwrap();
        assert!(matches!(
            mgr.diff_branch_patch("b1"),
            Err(StateError::PolicyViolation(_))
        ));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&seed);
        let _ = fs::remove_dir_all(&bad_seed);
    }

    #[test]
    fn missing_state_json_refuses_empty_catalog_and_cleanup_keeps_live_attached_branch() {
        let root = temp_dir("missing-state-live");
        let mut mgr = StateManager::open(&root, DirCopyDriver).unwrap();
        mgr.init_volume("work", VolumeMode::Branchable).unwrap();
        mgr.branch_rw("work", "work-s0", "live-br").unwrap();
        mgr.attach_branch("live-br", std::process::id()).unwrap();

        // cleanup_dead_uncommitted must NOT delete a branch held by a live PID.
        let report = mgr.cleanup_dead_uncommitted().unwrap();
        assert!(report.dropped_branches.is_empty());
        assert!(mgr.branch_path("live-br").exists());

        // Cold-boot cleanup_uncommitted matches StateMachine.lean and drops all branches.
        let cold_report = mgr.cleanup_uncommitted().unwrap();
        assert_eq!(cold_report.dropped_branches, vec!["live-br"]);
        assert!(!mgr.branch_path("live-br").exists());

        // Missing state.json with populated snapshots/ must fail closed instead of wiping data.
        fs::remove_file(root.join("state.json")).unwrap();
        assert!(matches!(
            StateManager::open(&root, DirCopyDriver),
            Err(StateError::PolicyViolation(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn staging_import_commit_abort_export_and_orphan_sweep() {
        let root = temp_dir("staging-lifecycle");
        let mut mgr = StateManager::open(&root, DirCopyDriver).unwrap();
        mgr.init_volume("repo", VolumeMode::Branchable).unwrap();

        let st = mgr.prepare_import_staging("repo").unwrap();
        let mut w = ImportStagingWriter::new(st.clone(), TransferLimits::default()).unwrap();
        w.add_dir("src", 0o755).unwrap();
        w.begin_file("src/app.rs", 0o644, 12).unwrap();
        w.write_file_chunk(b"fn main() {}").unwrap();
        w.end_file().unwrap();
        w.finish().unwrap();

        let snap = mgr.commit_import_staging("repo", &st).unwrap();
        assert!(!st.exists());
        let (resolved_id, resolved_path) = mgr.resolve_export_snapshot("repo", None).unwrap();
        assert_eq!(resolved_id, snap);
        assert_eq!(
            fs::read(resolved_path.join("src/app.rs")).unwrap(),
            b"fn main() {}"
        );

        // Chained escaping symlink caught by commit_import_staging and staging cleaned up.
        let bad_st = mgr.prepare_import_staging("repo").unwrap();
        let mut bw = ImportStagingWriter::new(bad_st.clone(), TransferLimits::default()).unwrap();
        bw.add_symlink("a/b/l1", "../..").unwrap();
        bw.add_symlink("x/l2", "../a/b/l1/../../..").unwrap();
        bw.finish().unwrap();
        assert!(matches!(
            mgr.commit_import_staging("repo", &bad_st),
            Err(StateError::PolicyViolation(_))
        ));
        assert!(!bad_st.exists());

        // Abort cleans up staging cleanly; orphan sweep removes leftover staging dirs.
        let ab = mgr.prepare_import_staging("repo").unwrap();
        mgr.abort_import_staging(&ab).unwrap();
        assert!(!ab.exists());

        let orphan = mgr.prepare_import_staging("repo").unwrap();
        let report = mgr.cleanup_dead_uncommitted().unwrap();
        assert!(!orphan.exists());
        assert!(
            report
                .removed_orphans
                .contains(&orphan.file_name().unwrap().to_string_lossy().into_owned())
        );
    }
}
