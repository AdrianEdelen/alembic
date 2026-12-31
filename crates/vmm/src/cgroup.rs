//! Pure-safe Linux cgroup v2 resource quota controller for Layer 1 VMM microVMs.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::VmmError;

const CGROUP_FS_ROOT: &str = "/sys/fs/cgroup";
pub const ALEMBIC_CGROUP_ROOT_ENV: &str = "ALEMBIC_CGROUP_ROOT";
const APPLIANCE_CONTROLLERS: &[&str] = &["cpu", "memory", "pids"];
const CPU_PERIOD_US: u64 = 100_000;
/// Default host `pids.max` ceiling per microVM (`cloud-hypervisor` + `virtiofsd` threads).
pub const DEFAULT_BOX_PIDS_MAX: u32 = 128;
#[cfg(test)]
const MOCK_CONTROL_FILES: &[&str] = &["cpu.max", "memory.max", "pids.max", "cgroup.procs"];

static CGROUP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Host-side cgroup v2 resource limits applied to a microVM (`cloud-hypervisor` + `virtiofsd`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLimits {
    /// CPU bandwidth quota as a percentage of one core (e.g. `100` -> `100000 100000`).
    pub cpu_quota_pct: Option<u32>,
    /// Hard memory ceiling in MiB (`memory.max`).
    pub memory_max_mib: Option<u32>,
    /// Maximum number of host processes/threads (`pids.max`).
    pub pids_max: Option<u32>,
    /// When `true`, fail closed (`VmmError::Io`) if cgroup v2 delegation is unavailable.
    /// When `false`, degrade cleanly and record `CgroupStatus::Unavailable(reason)`.
    pub strict: bool,
}

impl ResourceLimits {
    /// Default host cgroup limits for a box with `memory_mib` guest RAM (+128 MiB VMM headroom).
    pub fn default_for_box(memory_mib: u32) -> Self {
        Self {
            cpu_quota_pct: Some(100),
            memory_max_mib: Some(memory_mib.saturating_add(128)),
            pids_max: Some(DEFAULT_BOX_PIDS_MAX),
            strict: false,
        }
    }

    pub fn validate(&self) -> Result<(), VmmError> {
        if self.cpu_quota_pct == Some(0) {
            return Err(VmmError::InvalidConfig(
                "limits.cpu_quota_pct must be > 0".into(),
            ));
        }
        if self.memory_max_mib == Some(0) {
            return Err(VmmError::InvalidConfig(
                "limits.memory_max_mib must be > 0".into(),
            ));
        }
        if self.pids_max == Some(0) {
            return Err(VmmError::InvalidConfig(
                "limits.pids_max must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Runtime cgroup v2 attachment outcome recorded on `RunningBox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupStatus {
    Disabled,
    Active(PathBuf),
    Unavailable(String),
}

/// RAII handle to a per-box cgroup v2 leaf directory.
/// Dropping removes the leaf cgroup directory once child processes have exited.
#[derive(Debug)]
pub struct BoxCgroup {
    dir: PathBuf,
}

impl BoxCgroup {
    /// Creates a leaf cgroup directory under `cgroup_root` and writes configured resource limits.
    pub fn create(
        cgroup_root: &Path,
        box_name: &str,
        limits: &ResourceLimits,
    ) -> Result<Self, VmmError> {
        validate_box_name(box_name)?;
        limits.validate()?;

        maybe_enable_subtree_controllers(cgroup_root, limits);

        let dir = cgroup_root.join(box_name);
        fs::create_dir(&dir)
            .map_err(|e| VmmError::Io(format!("create cgroup {}: {e}", dir.display())))?;

        // Construct RAII handle immediately so any control-file error cleans up the leaf dir.
        let cg = Self { dir };

        if let Some(pct) = limits.cpu_quota_pct {
            let quota_us = u64::from(pct).saturating_mul(1_000);
            write_control_file(&cg.dir, "cpu.max", &format!("{quota_us} {CPU_PERIOD_US}\n"))?;
        }
        if let Some(mib) = limits.memory_max_mib {
            let bytes = u64::from(mib).saturating_mul(1024 * 1024);
            write_control_file(&cg.dir, "memory.max", &format!("{bytes}\n"))?;
        }
        if let Some(pids) = limits.pids_max {
            write_control_file(&cg.dir, "pids.max", &format!("{pids}\n"))?;
        }

        Ok(cg)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Attaches a host process ID to this box cgroup via `cgroup.procs`.
    pub fn add_pid(&self, pid: u32) -> Result<(), VmmError> {
        let procs_path = self.dir.join("cgroup.procs");
        let mut opts = OpenOptions::new();
        opts.write(true).append(true);
        #[cfg(test)]
        if !procs_path.exists() && !is_real_cgroupfs(&self.dir) {
            opts.create(true);
        }
        let mut file = opts
            .open(&procs_path)
            .map_err(|e| VmmError::Io(format!("open {}: {e}", procs_path.display())))?;
        file.write_all(format!("{pid}\n").as_bytes())
            .map_err(|e| VmmError::Io(format!("write pid {pid} to {}: {e}", procs_path.display())))
    }

    fn cleanup(&self) {
        if !self.dir.exists() {
            return;
        }
        // Kernel cgroup v2 may briefly return EBUSY while dying tasks drain after wait().
        for attempt in 0..20 {
            match fs::remove_dir(&self.dir) {
                Ok(()) => return,
                Err(e) if e.kind() == ErrorKind::NotFound => return,
                Err(e) if e.kind() == ErrorKind::ResourceBusy && attempt < 19 => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        // In mock tempdir unit tests, remove only the synthetic control files before rmdir.
        #[cfg(test)]
        if !is_real_cgroupfs(&self.dir) {
            for name in MOCK_CONTROL_FILES {
                let _ = fs::remove_file(self.dir.join(name));
            }
            let _ = fs::remove_dir(&self.dir);
        }
    }
}

impl Drop for BoxCgroup {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Parses the unified cgroup v2 relative path (`0::<path>`) from `/proc/self/cgroup` text.
pub fn parse_proc_cgroup_v2(proc_cgroup: &str) -> Option<String> {
    for line in proc_cgroup.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim().trim_start_matches('/').to_string());
        }
    }
    None
}

/// Resolves the current process's cgroup v2 parent directory under `cgroup_fs_root`.
pub fn detect_cgroup_parent_under(
    cgroup_fs_root: &Path,
    proc_cgroup: &str,
) -> Result<PathBuf, VmmError> {
    let rel = parse_proc_cgroup_v2(proc_cgroup).ok_or_else(|| {
        VmmError::Io("no unified cgroup v2 (0::) entry in /proc/self/cgroup".into())
    })?;
    let mut candidate = if rel.is_empty() {
        cgroup_fs_root.to_path_buf()
    } else {
        if Path::new(&rel)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(VmmError::Io(format!(
                "unexpected cgroup v2 path components in /proc/self/cgroup: {rel:?}"
            )));
        }
        cgroup_fs_root.join(&rel)
    };
    // Systemd `DelegateSubgroup=init.scope` places the daemon in `<unit>/init.scope`;
    // step up to `<unit>` so sibling microVM leaf cgroups avoid EBUSY (no-internal-processes).
    if candidate.file_name().and_then(|n| n.to_str()) == Some("init.scope")
        && let Some(parent) = candidate.parent()
        && parent.starts_with(cgroup_fs_root)
    {
        candidate = parent.to_path_buf();
    }
    if !candidate.is_dir() {
        return Err(VmmError::Io(format!(
            "cgroup v2 parent directory does not exist: {}",
            candidate.display()
        )));
    }
    Ok(candidate)
}

/// Prepares an appliance cgroup v2 root hierarchy under `cgroup_fs_root`:
///
/// 1. Creates `<cgroup_fs_root>/init.scope` and moves `pid1` into `init.scope/cgroup.procs`
///    (satisfying Linux cgroup v2's no-internal-processes rule to prevent `EBUSY`).
/// 2. Reads `<cgroup_fs_root>/cgroup.controllers` and enables available controllers among
///    `cpu`, `memory`, and `pids` in `<cgroup_fs_root>/cgroup.subtree_control`.
/// 3. Creates `<cgroup_fs_root>/boxes` and enables those same available controllers in
///    `<cgroup_fs_root>/boxes/cgroup.subtree_control`.
/// 4. Returns `<cgroup_fs_root>/boxes`.
pub fn setup_appliance_cgroup_hierarchy(
    cgroup_fs_root: &Path,
    pid1: u32,
) -> Result<PathBuf, VmmError> {
    if pid1 == 0 {
        return Err(VmmError::InvalidConfig("pid1 must be > 0".into()));
    }
    if !cgroup_fs_root.is_dir() {
        return Err(VmmError::Io(format!(
            "cgroup v2 root directory does not exist: {}",
            cgroup_fs_root.display()
        )));
    }

    // Step 1: Move PID 1 out of the root cgroup BEFORE enabling subtree controllers.
    let init_scope = cgroup_fs_root.join("init.scope");
    create_cgroup_dir(&init_scope)?;
    write_control_file(&init_scope, "cgroup.procs", &format!("{pid1}\n"))?;

    // Step 2: Enable available controllers among cpu/memory/pids at the root.
    let controllers_path = cgroup_fs_root.join("cgroup.controllers");
    let raw_controllers = fs::read_to_string(&controllers_path)
        .map_err(|e| VmmError::Io(format!("read {}: {e}", controllers_path.display())))?;
    let available: Vec<&str> = raw_controllers.split_whitespace().collect();
    let enable_tokens: Vec<String> = APPLIANCE_CONTROLLERS
        .iter()
        .copied()
        .filter(|ctrl| available.contains(ctrl))
        .map(|ctrl| format!("+{ctrl}"))
        .collect();
    let subtree_payload = if enable_tokens.is_empty() {
        None
    } else {
        Some(format!("{}\n", enable_tokens.join(" ")))
    };

    if let Some(ref payload) = subtree_payload {
        write_control_file(cgroup_fs_root, "cgroup.subtree_control", payload)?;
    }

    // Step 3: Create the dedicated `boxes/` parent cgroup and delegate controllers to box leaves.
    let boxes_dir = cgroup_fs_root.join("boxes");
    create_cgroup_dir(&boxes_dir)?;
    if let Some(ref payload) = subtree_payload {
        write_control_file(&boxes_dir, "cgroup.subtree_control", payload)?;
    }

    Ok(boxes_dir)
}

fn create_cgroup_dir(path: &Path) -> Result<(), VmmError> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        Err(e) => Err(VmmError::Io(format!(
            "create cgroup {}: {e}",
            path.display()
        ))),
    }
}

fn resolve_cgroup_parent_with(
    cgroup_fs_root: &Path,
    env_override: Option<&Path>,
    read_proc_cgroup: impl FnOnce() -> Result<String, VmmError>,
) -> Result<PathBuf, VmmError> {
    if let Some(root) = env_override {
        if !root.is_dir() {
            return Err(VmmError::Io(format!(
                "{ALEMBIC_CGROUP_ROOT_ENV} directory does not exist: {}",
                root.display()
            )));
        }
        return Ok(root.to_path_buf());
    }

    for preferred in ["boxes", "alembic"] {
        let candidate = cgroup_fs_root.join(preferred);
        if candidate.is_dir() {
            return Ok(candidate);
        }
    }

    let raw = read_proc_cgroup()?;
    detect_cgroup_parent_under(cgroup_fs_root, &raw)
}

/// Auto-detects the host cgroup v2 parent directory for boxes.
///
/// Precedence:
/// 1. `ALEMBIC_CGROUP_ROOT` environment variable (if set and non-empty).
/// 2. `/sys/fs/cgroup/boxes` (if it exists and is a directory).
/// 3. `/sys/fs/cgroup/alembic` (if it exists and is a directory).
/// 4. Current process's unified cgroup v2 path from `/proc/self/cgroup`.
pub fn detect_cgroup_parent() -> Result<PathBuf, VmmError> {
    let env_override = std::env::var_os(ALEMBIC_CGROUP_ROOT_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_cgroup_parent_with(Path::new(CGROUP_FS_ROOT), env_override.as_deref(), || {
        fs::read_to_string("/proc/self/cgroup")
            .map_err(|e| VmmError::Io(format!("read /proc/self/cgroup: {e}")))
    })
}

/// Creates a per-box cgroup under `cgroup_root` applying `limits.strict` semantics.
pub(crate) fn setup_box_cgroup_in(
    cgroup_root_res: Result<PathBuf, VmmError>,
    box_name: &str,
    limits: &ResourceLimits,
) -> Result<(Option<BoxCgroup>, CgroupStatus), VmmError> {
    limits.validate()?;
    match cgroup_root_res.and_then(|parent| BoxCgroup::create(&parent, box_name, limits)) {
        Ok(cg) => {
            let path = cg.dir().to_path_buf();
            Ok((Some(cg), CgroupStatus::Active(path)))
        }
        Err(err) if limits.strict => Err(err),
        Err(err) => Ok((None, CgroupStatus::Unavailable(err.to_string()))),
    }
}

/// Auto-detects the host cgroup v2 parent and creates a unique leaf cgroup for a microVM.
pub(crate) fn setup_box_cgroup(
    limits: &ResourceLimits,
) -> Result<(Option<BoxCgroup>, CgroupStatus), VmmError> {
    let seq = CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let box_name = format!("alembic-box-{}-{seq}", std::process::id());
    setup_box_cgroup_in(detect_cgroup_parent(), &box_name, limits)
}

fn validate_box_name(name: &str) -> Result<(), VmmError> {
    let valid = !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(VmmError::InvalidConfig(format!(
            "invalid cgroup box_name: {name:?}"
        )))
    }
}

#[cfg(test)]
fn is_real_cgroupfs(path: &Path) -> bool {
    path.starts_with(CGROUP_FS_ROOT)
}

fn maybe_enable_subtree_controllers(cgroup_root: &Path, limits: &ResourceLimits) {
    let subtree = cgroup_root.join("cgroup.subtree_control");
    if !subtree.exists() {
        return;
    }
    let mut enable = Vec::new();
    if limits.cpu_quota_pct.is_some() {
        enable.push("+cpu");
    }
    if limits.memory_max_mib.is_some() {
        enable.push("+memory");
    }
    if limits.pids_max.is_some() {
        enable.push("+pids");
    }
    if !enable.is_empty() {
        // Best effort: may already be enabled or blocked by no-internal-processes rule;
        // subsequent control-file writes act as the authoritative enforcement check.
        let _ = fs::write(&subtree, format!("{}\n", enable.join(" ")));
    }
}

fn write_control_file(dir: &Path, file_name: &str, value: &str) -> Result<(), VmmError> {
    let path = dir.join(file_name);
    let mut opts = OpenOptions::new();
    opts.write(true).truncate(true);
    #[cfg(test)]
    if !is_real_cgroupfs(dir) {
        opts.create(true);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| VmmError::Io(format!("open {}: {e}", path.display())))?;
    file.write_all(value.as_bytes())
        .map_err(|e| VmmError::Io(format!("write {}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "alembic-cgroup-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn default_for_box_sets_expected_limits() {
        let lim = ResourceLimits::default_for_box(256);
        assert_eq!(lim.cpu_quota_pct, Some(100));
        assert_eq!(lim.memory_max_mib, Some(384));
        assert_eq!(lim.pids_max, Some(DEFAULT_BOX_PIDS_MAX));
        assert!(!lim.strict);

        let sat = ResourceLimits::default_for_box(u32::MAX);
        assert_eq!(sat.memory_max_mib, Some(u32::MAX));
    }

    #[test]
    fn creates_limits_attaches_pids_and_drops_cleanly_in_mock_root() {
        let tmp = TempDir::new("mock-root");
        let limits = ResourceLimits::default_for_box(256);

        let cg_dir;
        {
            let cg = BoxCgroup::create(&tmp.0, "box-alpha", &limits).unwrap();
            cg_dir = cg.dir().to_path_buf();
            assert!(cg_dir.is_dir());

            assert_eq!(
                fs::read_to_string(cg_dir.join("cpu.max")).unwrap().trim(),
                "100000 100000"
            );
            assert_eq!(
                fs::read_to_string(cg_dir.join("memory.max"))
                    .unwrap()
                    .trim(),
                (384u64 * 1024 * 1024).to_string()
            );
            assert_eq!(
                fs::read_to_string(cg_dir.join("pids.max")).unwrap().trim(),
                DEFAULT_BOX_PIDS_MAX.to_string()
            );

            cg.add_pid(1001).unwrap();
            cg.add_pid(1002).unwrap();
            let procs = fs::read_to_string(cg_dir.join("cgroup.procs")).unwrap();
            let lines: Vec<&str> = procs.lines().collect();
            assert_eq!(lines, vec!["1001", "1002"]);
        }

        assert!(
            !cg_dir.exists(),
            "RAII Drop must remove the leaf cgroup directory: {}",
            cg_dir.display()
        );
    }

    #[test]
    fn strict_mode_fails_closed_when_unwritable_and_non_strict_degrades() {
        let tmp = TempDir::new("unwritable");

        // Regular file cannot host child cgroup directories even when running as root.
        let blocked_parent = tmp.0.join("not-a-dir");
        fs::write(&blocked_parent, b"blocked").unwrap();

        let mut strict_limits = ResourceLimits::default_for_box(256);
        strict_limits.strict = true;
        match setup_box_cgroup_in(Ok(blocked_parent.clone()), "box-strict", &strict_limits) {
            Err(VmmError::Io(_)) => {}
            other => panic!("expected VmmError::Io in strict mode, got {other:?}"),
        }

        let non_strict = ResourceLimits::default_for_box(256);
        let (cg, status) =
            setup_box_cgroup_in(Ok(blocked_parent), "box-relaxed", &non_strict).unwrap();
        assert!(cg.is_none());
        assert!(
            matches!(status, CgroupStatus::Unavailable(ref msg) if !msg.is_empty()),
            "expected CgroupStatus::Unavailable, got {status:?}"
        );

        // Also test read-only directory permissions when running unprivileged.
        let ro_parent = tmp.0.join("ro-cgroup-root");
        fs::create_dir(&ro_parent).unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();
        let probe = fs::create_dir(ro_parent.join("perm-probe"));
        if probe.is_ok() {
            // Running with CAP_DAC_OVERRIDE (root); clean up probe.
            let _ = fs::remove_dir(ro_parent.join("perm-probe"));
        } else {
            assert!(matches!(
                BoxCgroup::create(&ro_parent, "box-ro", &strict_limits),
                Err(VmmError::Io(_))
            ));
        }
        let _ = fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755));
    }

    #[test]
    fn parses_proc_cgroup_v2_and_validates_inputs() {
        let tmp = TempDir::new("detect");
        let leaf = tmp.0.join("user.slice").join("user-1000.slice");
        fs::create_dir_all(&leaf).unwrap();

        let proc_root = "0::/\n";
        assert_eq!(
            detect_cgroup_parent_under(&tmp.0, proc_root).unwrap(),
            tmp.0
        );

        let proc_nested = "1:name=systemd:/legacy\n0::/user.slice/user-1000.slice\n";
        assert_eq!(
            detect_cgroup_parent_under(&tmp.0, proc_nested).unwrap(),
            leaf
        );

        let unit_dir = tmp.0.join("system.slice").join("alembicd.service");
        let init_scope = unit_dir.join("init.scope");
        fs::create_dir_all(&init_scope).unwrap();
        let proc_delegated = "0::/system.slice/alembicd.service/init.scope\n";
        assert_eq!(
            detect_cgroup_parent_under(&tmp.0, proc_delegated).unwrap(),
            unit_dir
        );

        assert!(matches!(
            detect_cgroup_parent_under(&tmp.0, "1:cpu:/legacy\n"),
            Err(VmmError::Io(_))
        ));
        assert!(matches!(
            detect_cgroup_parent_under(&tmp.0, "0::/../../etc\n"),
            Err(VmmError::Io(_))
        ));

        let lim = ResourceLimits::default_for_box(256);
        assert!(matches!(
            BoxCgroup::create(&tmp.0, "../escape", &lim),
            Err(VmmError::InvalidConfig(_))
        ));

        let mut zero_cpu = lim.clone();
        zero_cpu.cpu_quota_pct = Some(0);
        assert!(matches!(
            zero_cpu.validate(),
            Err(VmmError::InvalidConfig(_))
        ));
    }

    #[test]
    fn resolves_cgroup_parent_with_env_and_leaf_root_precedence() {
        let tmp = TempDir::new("precedence");
        let fallback_leaf = tmp.0.join("user.slice");
        fs::create_dir_all(&fallback_leaf).unwrap();
        let proc_text = "0::/user.slice\n";

        // 4. Fallback to /proc/self/cgroup when neither env nor boxes/alembic exists.
        assert_eq!(
            resolve_cgroup_parent_with(&tmp.0, None, || Ok(proc_text.into())).unwrap(),
            fallback_leaf
        );

        // 3. Prefer `alembic/` when `boxes/` does not exist.
        let alembic_dir = tmp.0.join("alembic");
        fs::create_dir(&alembic_dir).unwrap();
        assert_eq!(
            resolve_cgroup_parent_with(&tmp.0, None, || Ok(proc_text.into())).unwrap(),
            alembic_dir
        );

        // 2. Prefer `boxes/` over `alembic/` and `/proc/self/cgroup`.
        let boxes_dir = tmp.0.join("boxes");
        fs::create_dir(&boxes_dir).unwrap();
        assert_eq!(
            resolve_cgroup_parent_with(&tmp.0, None, || Ok(proc_text.into())).unwrap(),
            boxes_dir
        );

        // 1. Explicit `ALEMBIC_CGROUP_ROOT` wins over everything.
        let custom_dir = tmp.0.join("custom-root");
        fs::create_dir(&custom_dir).unwrap();
        assert_eq!(
            resolve_cgroup_parent_with(&tmp.0, Some(&custom_dir), || Ok(proc_text.into())).unwrap(),
            custom_dir
        );

        // Missing explicit override fails closed.
        let missing = tmp.0.join("does-not-exist");
        assert!(matches!(
            resolve_cgroup_parent_with(&tmp.0, Some(&missing), || Ok(proc_text.into())),
            Err(VmmError::Io(_))
        ));
    }

    #[test]
    fn setups_appliance_cgroup_hierarchy_and_supports_strict_box_creation() {
        let tmp = TempDir::new("appliance-hierarchy");
        fs::write(
            tmp.0.join("cgroup.controllers"),
            "cpuset cpu io memory hugetlb pids\n",
        )
        .unwrap();

        let boxes = setup_appliance_cgroup_hierarchy(&tmp.0, 1).unwrap();
        assert_eq!(boxes, tmp.0.join("boxes"));
        assert!(boxes.is_dir());
        assert_eq!(
            fs::read_to_string(tmp.0.join("init.scope").join("cgroup.procs")).unwrap(),
            "1\n"
        );
        assert_eq!(
            fs::read_to_string(tmp.0.join("cgroup.subtree_control")).unwrap(),
            "+cpu +memory +pids\n"
        );
        assert_eq!(
            fs::read_to_string(boxes.join("cgroup.subtree_control")).unwrap(),
            "+cpu +memory +pids\n"
        );

        // Re-running is idempotent.
        assert_eq!(setup_appliance_cgroup_hierarchy(&tmp.0, 1).unwrap(), boxes);

        // Strict BoxCgroup creation succeeds under `boxes/` and cleans up cleanly.
        let mut strict_limits = ResourceLimits::default_for_box(256);
        strict_limits.strict = true;
        let (cg, status) =
            setup_box_cgroup_in(Ok(boxes.clone()), "strict-box-1", &strict_limits).unwrap();
        let cg = cg.expect("strict cgroup must be active under boxes/");
        assert_eq!(status, CgroupStatus::Active(boxes.join("strict-box-1")));
        assert_eq!(
            fs::read_to_string(cg.dir().join("cpu.max")).unwrap().trim(),
            "100000 100000"
        );
        assert_eq!(
            fs::read_to_string(cg.dir().join("memory.max"))
                .unwrap()
                .trim(),
            (384u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            fs::read_to_string(cg.dir().join("pids.max"))
                .unwrap()
                .trim(),
            DEFAULT_BOX_PIDS_MAX.to_string()
        );
        cg.add_pid(4242).unwrap();
        assert_eq!(
            fs::read_to_string(cg.dir().join("cgroup.procs"))
                .unwrap()
                .trim(),
            "4242"
        );
        let box_dir = cg.dir().to_path_buf();
        drop(cg);
        assert!(!box_dir.exists());
    }

    #[test]
    fn appliance_hierarchy_moves_pid1_before_writing_subtree_control_and_filters_controllers() {
        // Prove strict ordering: make `cgroup.subtree_control` a directory so opening it for write
        // fails (EISDIR, even as root). `init.scope/cgroup.procs` must already contain PID 1.
        let ordered = TempDir::new("order-check");
        fs::write(ordered.0.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        fs::create_dir(ordered.0.join("cgroup.subtree_control")).unwrap();

        assert!(matches!(
            setup_appliance_cgroup_hierarchy(&ordered.0, 1),
            Err(VmmError::Io(_))
        ));
        assert_eq!(
            fs::read_to_string(ordered.0.join("init.scope").join("cgroup.procs")).unwrap(),
            "1\n"
        );
        assert!(!ordered.0.join("boxes").exists());

        // Partial controller availability enables only controllers present in `cgroup.controllers`.
        let partial = TempDir::new("partial-controllers");
        fs::write(partial.0.join("cgroup.controllers"), "memory pids\n").unwrap();
        let boxes = setup_appliance_cgroup_hierarchy(&partial.0, 1).unwrap();
        assert_eq!(
            fs::read_to_string(partial.0.join("cgroup.subtree_control")).unwrap(),
            "+memory +pids\n"
        );
        assert_eq!(
            fs::read_to_string(boxes.join("cgroup.subtree_control")).unwrap(),
            "+memory +pids\n"
        );

        // Reject invalid PID 0.
        assert!(matches!(
            setup_appliance_cgroup_hierarchy(&partial.0, 0),
            Err(VmmError::InvalidConfig(_))
        ));
    }
}
