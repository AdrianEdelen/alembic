//! Persistent catalog data model, error types, and atomic lock/read/write helpers.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use alembic_gatekeeper::persist::{AtomicFileLock, O_NOFOLLOW, atomic_write_json};
use alembic_gatekeeper::{
    HostPolicy, HostPolicyError, Integrity, Sensitivity, VolumeMode, VolumeSpec,
};
use serde::{Deserialize, Serialize};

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

/// Options for creating a writable CoW branch with explicit ownership metadata.
#[derive(Debug, Clone)]
pub struct BranchOpts<'a> {
    pub volume: &'a str,
    pub base_snap: &'a str,
    pub branch_id: &'a str,
    pub intent: BranchIntent,
    pub tainted: bool,
    pub created_by_planner: bool,
    pub owner_session: Option<String>,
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

pub(crate) fn validate_cas_commit(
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

pub(crate) fn validate_id(id: &str) -> Result<()> {
    alembic_gatekeeper::validate_id(id).map_err(|_| StateError::InvalidId(id.to_string()))
}

pub(crate) fn reconcile_policy_locked(catalog: &mut Catalog) -> Result<usize> {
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

pub(crate) fn mark_policy_volume_untrusted(policy: &mut HostPolicy, volume: &str) -> Result<()> {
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

pub(crate) fn read_catalog(root: &Path) -> Result<Catalog> {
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

pub(crate) struct CatalogLock;

impl CatalogLock {
    pub(crate) fn acquire(root: &Path) -> Result<AtomicFileLock> {
        Ok(AtomicFileLock::acquire(&root.join("state.lock"))?)
    }
}

pub(crate) fn write_catalog_atomic(root: &Path, catalog: &Catalog) -> Result<()> {
    Ok(atomic_write_json(&root.join("state.json"), catalog)?)
}
