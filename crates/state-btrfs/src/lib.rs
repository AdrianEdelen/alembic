#![forbid(unsafe_code)]

pub mod diff;
pub mod driver;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use diff::{diff_trees, DiffEntry, DiffKind};
use driver::{fsync_dir, fsync_tree};
pub use driver::{BtrfsDriver, CoWDriver, DirCopyDriver};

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

/// Layer 1 CoW State Manager implementing ADR-0001 and ADR-0003.
pub struct StateManager<D: CoWDriver> {
    root: PathBuf,
    driver: D,
    catalog: Catalog,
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
        })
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

    /// Initializes a new volume with an empty sealed read-only initial snapshot.
    pub fn init_volume(&mut self, name: &str, mode: VolumeMode) -> Result<Volume> {
        validate_id(name)?;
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
            },
        );
        self.persist()?;
        Ok(vol)
    }

    /// Acquires a permanent service RW lease (allowed strictly on `Exclusive` volumes).
    pub fn acquire_permanent_lease(&mut self, vol: &str, actor: &str) -> Result<()> {
        validate_id(vol)?;
        validate_id(actor)?;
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

    /// Creates a writable CoW clone enforcing ADR-0001 volume mode and lease invariants.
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
            },
        );
        self.persist()?;
        Ok(dst)
    }

    /// Op 3: Flushes (`fsync`) and seals a writable branch read-only as `new_snap_id`.
    pub fn seal_ro(&mut self, branch_id: &str, new_snap_id: &str) -> Result<PathBuf> {
        validate_id(branch_id)?;
        validate_id(new_snap_id)?;
        self.reload()?;

        let branch = self.branch(branch_id)?.clone();
        if branch.frozen {
            return Err(StateError::PolicyViolation(format!(
                "branch {branch_id:?} is already sealed"
            )));
        }
        if self.catalog.snapshots.contains_key(new_snap_id) {
            return Err(StateError::AlreadyExists(format!("snapshot {new_snap_id}")));
        }

        let src = self.branch_path(branch_id);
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
    /// On CAS conflict, retains `new_snap` as a sealed RO snapshot for inspection (ADR-0001).
    pub fn cas_head(&mut self, vol: &str, expected_base: &str, new_snap: &str) -> Result<()> {
        validate_id(vol)?;
        validate_id(expected_base)?;
        validate_id(new_snap)?;
        self.reload()?;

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

    /// Seals a branch RO and atomically commits it via `cas_head`.
    pub fn commit_branch(&mut self, vol: &str, branch_id: &str) -> Result<String> {
        validate_id(vol)?;
        validate_id(branch_id)?;
        self.reload()?;

        let branch = self.branch(branch_id)?.clone();
        if branch.volume != vol {
            return Err(StateError::PolicyViolation(format!(
                "branch {branch_id:?} belongs to {:?}, not {vol:?}",
                branch.volume
            )));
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
                self.seal_ro(branch_id, &candidate)?;
                candidate
            }
        };
        self.cas_head(vol, &branch.base, &snap_id)?;
        Ok(snap_id)
    }

    /// Discards an uncommitted branch and releases any maintenance lease with zero drift.
    pub fn discard_branch(&mut self, branch_id: &str) -> Result<()> {
        validate_id(branch_id)?;
        self.reload()?;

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

        if let Some(ref snap_id) = branch.sealed_snap {
            if !self.is_head(snap_id) {
                let snap_dir = self.snapshot_path(snap_id);
                if snap_dir.exists() {
                    self.driver.delete_subvol(&snap_dir)?;
                    fsync_dir(&self.root.join("snapshots"))?;
                }
                self.catalog.snapshots.remove(snap_id);
            }
        }

        if let Some(vol) = self.catalog.volumes.get_mut(&branch.volume) {
            if vol.lease == Lease::Maint(branch_id.to_string()) {
                vol.lease = Lease::None;
            }
        }

        self.persist()
    }

    /// Boot-time recovery: drops leaked uncommitted branches, orphan dirs, and stale leases
    /// while leaving every volume's `HEAD` and retained conflict snapshots intact.
    pub fn cleanup_uncommitted(&mut self) -> Result<CleanupReport> {
        self.reload()?;

        let tmp_catalog = self.root.join("catalog.json.tmp");
        if tmp_catalog.exists() {
            fs::remove_file(&tmp_catalog)?;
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
                if path.is_dir() {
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
    let valid = !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(StateError::InvalidId(id.to_string()))
    }
}

fn read_catalog(root: &Path) -> Result<Catalog> {
    let path = root.join("catalog.json");
    if !path.exists() {
        return Ok(Catalog::default());
    }
    Ok(serde_json::from_slice(&fs::read(&path)?)?)
}

fn write_catalog_atomic(root: &Path, catalog: &Catalog) -> Result<()> {
    let tmp = root.join("catalog.json.tmp");
    let dst = root.join("catalog.json");
    let mut file = File::create(&tmp)?;
    file.write_all(&serde_json::to_vec_pretty(catalog)?)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, &dst)?;
    fsync_dir(root)?;
    Ok(())
}
