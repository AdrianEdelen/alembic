#![forbid(unsafe_code)]

pub mod diff;
pub mod driver;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use serde::{Deserialize, Serialize};

pub use diff::{DiffEntry, DiffKind, diff_trees, find_hostile_entries, read_file_no_follow};
pub use driver::{
    BtrfsDriver, CoWDriver, DirCopyDriver, build_btrfs_qgroup_destroy_args, build_btrfs_quota_args,
    build_btrfs_quota_enable_args, build_btrfs_quota_enable_simple_args, parse_subvol_id,
};
use driver::{fsync_dir, fsync_tree};

pub type Result<T> = std::result::Result<T, StateError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeMode {
    Exclusive,
    Branchable,
}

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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub volumes: BTreeMap<String, Volume>,
    pub snapshots: BTreeMap<String, Snapshot>,
    pub branches: BTreeMap<String, Branch>,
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
            StateError::Io(err) => write!(f, "I/O error: {err}"),
            StateError::Codec(err) => write!(f, "catalog serialization error: {err}"),
        }
    }
}

impl std::error::Error for StateError {}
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
}

impl<D: CoWDriver> StateManager<D> {
    pub fn open(root: impl Into<PathBuf>, driver: D) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("snapshots"))?;
        fs::create_dir_all(root.join("branches"))?;
        let catalog = read_catalog(&root)?;
        Ok(Self {
            root,
            driver,
            catalog,
            branch_quota_bytes: None,
        })
    }

    /// Configures an optional per-branch storage quota applied to every writable branch
    /// created by `branch_rw` / `branch_rw_with_intent`.
    pub fn set_branch_quota(&mut self, max_bytes: Option<u64>) {
        self.branch_quota_bytes = max_bytes;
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

    /// Marks or clears whether `branch_id` was created by the untrusted Planner role,
    /// persisted atomically under `CatalogLock`.
    pub fn set_branch_created_by_planner(&mut self, branch_id: &str, v: bool) -> Result<()> {
        validate_id(branch_id)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        let branch = self
            .catalog
            .branches
            .get_mut(branch_id)
            .ok_or_else(|| StateError::NotFound(format!("branch {branch_id}")))?;
        branch.created_by_planner = v;
        self.persist()
    }

    /// Atomically rewinds `volume`'s `HEAD` pointer to an existing snapshot belonging to `volume`.
    /// Rejects volumes holding an active `Lease::Permanent` or `Lease::Maint` (fail closed).
    pub fn rewind_volume(&mut self, volume: &str, snapshot_id: &str) -> Result<Volume> {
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

        let vol_mut = self.volume_mut(volume)?;
        vol_mut.head = snapshot_id.to_string();
        let updated = vol_mut.clone();
        self.persist()?;
        Ok(updated)
    }

    /// Initializes a new volume with an empty sealed read-only initial snapshot.
    pub fn init_volume(&mut self, name: &str, mode: VolumeMode) -> Result<Volume> {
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
            let _ = self.driver.delete_subvol(&dst);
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
                tainted: false,
                created_by_planner: false,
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

    /// Op 5: Atomic Compare-And-Swap on `vol.head`.
    /// On CAS conflict, retains `new_snap` as a sealed RO snapshot for inspection.
    pub fn cas_head(&mut self, vol: &str, expected_base: &str, new_snap: &str) -> Result<()> {
        validate_id(vol)?;
        validate_id(expected_base)?;
        validate_id(new_snap)?;
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;
        self.cas_head_locked(vol, expected_base, new_snap)
    }

    fn cas_head_locked(&mut self, vol: &str, expected_base: &str, new_snap: &str) -> Result<()> {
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
        self.persist()
    }

    /// Seals a branch RO and atomically commits it via `cas_head` under a single `CatalogLock`.
    pub fn commit_branch(&mut self, vol: &str, branch_id: &str) -> Result<String> {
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

        let snap_id = match branch.sealed_snap {
            Some(id) => id,
            None => {
                let candidate = self.next_snap_id(vol, branch_id);
                self.seal_ro_locked(branch_id, &candidate)?;
                candidate
            }
        };
        self.cas_head_locked(vol, &branch.base, &snap_id)?;
        Ok(snap_id)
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
            self.driver.delete_subvol(&branch_dir)?;
            fsync_dir(&self.root.join("branches"))?;
        }

        if let Some(ref snap_id) = branch.sealed_snap
            && !self.is_head(snap_id)
        {
            let snap_dir = self.snapshot_path(snap_id);
            if snap_dir.exists() {
                self.driver.delete_subvol(&snap_dir)?;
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

    /// Boot-time recovery: drops leaked uncommitted branches, orphan dirs, and stale leases
    /// while leaving every volume's `HEAD` and retained conflict snapshots intact.
    pub fn cleanup_uncommitted(&mut self) -> Result<CleanupReport> {
        // Boot-time recovery runs before any workers start: clear any stale lockfile first.
        let _ = fs::remove_file(self.root.join("catalog.lock"));
        let _lock = CatalogLock::acquire(&self.root)?;
        self.reload()?;

        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "catalog.json.tmp" || name.starts_with("catalog.json.tmp.") {
                let _ = fs::remove_file(entry.path());
            }
        }

        let mut dropped_branches = Vec::new();
        let branches: Vec<Branch> = self.catalog.branches.values().cloned().collect();
        for branch in branches {
            let branch_dir = self.branch_path(&branch.id);
            if branch_dir.exists() {
                self.driver.delete_subvol(&branch_dir)?;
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
                        self.driver.delete_subvol(&snap_dir)?;
                    }
                    self.catalog.snapshots.remove(snap_id);
                }
            }
            self.catalog.branches.remove(&branch.id);
            dropped_branches.push(branch.id);
        }

        let mut removed_orphans = Vec::new();
        self.reap_orphans(&self.root.join("branches"), &mut removed_orphans, |_| true)?;
        let known_snaps = self.catalog.snapshots.clone();
        self.reap_orphans(&self.root.join("snapshots"), &mut removed_orphans, |name| {
            !known_snaps.contains_key(name)
        })?;
        removed_orphans.sort();

        let mut released_leases = Vec::new();
        for vol in self.catalog.volumes.values_mut() {
            if vol.lease != Lease::None {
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
                    self.driver.delete_subvol(&path)?;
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

fn read_catalog(root: &Path) -> Result<Catalog> {
    let path = root.join("catalog.json");
    if !path.exists() {
        return Ok(Catalog::default());
    }
    Ok(serde_json::from_slice(&fs::read(&path)?)?)
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == std::process::id() || !Path::new("/proc").is_dir() {
        return true;
    }
    Path::new(&format!("/proc/{pid}")).exists()
}

fn is_stale_pid_lock(lock_path: &Path) -> bool {
    if let Ok(meta) = fs::metadata(lock_path)
        && meta.len() == 0
        && meta
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(2))
    {
        return true;
    }
    if !Path::new("/proc").is_dir() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(lock_path) else {
        return false;
    };
    let Ok(pid) = raw.trim().parse::<u32>() else {
        return false;
    };
    pid > 0 && pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists()
}

struct CatalogLock {
    path: PathBuf,
}

impl CatalogLock {
    fn acquire(root: &Path) -> Result<Self> {
        let path = root.join("catalog.lock");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    if let Err(err) = f.write_all(format!("{}\n", std::process::id()).as_bytes()) {
                        drop(f);
                        let _ = fs::remove_file(&path);
                        return Err(StateError::Io(err));
                    }
                    return Ok(Self { path });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if is_stale_pid_lock(&path) {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(StateError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out acquiring state catalog.lock",
                        )));
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(StateError::Io(e)),
            }
        }
    }
}

impl Drop for CatalogLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn write_catalog_atomic(root: &Path, catalog: &Catalog) -> Result<()> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = root.join(format!("catalog.json.tmp.{}.{seq}", std::process::id()));
    let dst = root.join("catalog.json");
    let mut payload = serde_json::to_vec_pretty(catalog)?;
    payload.push(b'\n');

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(&payload)?;
        file.sync_all()
    })();
    if let Err(err) = write_res.and_then(|()| fs::rename(&tmp, &dst)) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    fsync_dir(root)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "alembic-state-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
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

        let lock_path = root.join("catalog.lock");
        fs::write(&lock_path, b"").unwrap();
        thread::sleep(Duration::from_millis(2100));

        mgr.snapshot_ro("v", "v-s1").unwrap();
        assert!(!lock_path.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
