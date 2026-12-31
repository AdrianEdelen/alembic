//! Narrow Supervisor VMM launcher: `boot_box`, `run_ephemeral`, `stop_box`.
//!
//! Enforces the zero-NIC invariant (zero `--net` flags; all host↔guest I/O over `vsock`)
//! and mounts immutable FFI artifacts strictly read-only via `virtiofsd`.

#![forbid(unsafe_code)]

pub mod cgroup;
pub mod pty_sanitize;
pub mod vsock;

pub use cgroup::{
    BoxCgroup, CgroupStatus, DEFAULT_BOX_PIDS_MAX, ResourceLimits, setup_appliance_cgroup_hierarchy,
};
pub use pty_sanitize::PtySanitizer;

use std::fmt::{self, Write as _};
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const SOCKET_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
/// Linux x86_64 `COMMAND_LINE_SIZE` limit (2048 bytes).
const MAX_CMDLINE_BYTES: usize = 2048;
const FIRST_DYNAMIC_VSOCK_CID: u32 = 100;

pub const DEFAULT_EGRESS_VSOCK_PORT: u32 = 3128;
pub const DEFAULT_EGRESS_GUEST_LOCAL_PORT: u16 = 3128;
pub const DEFAULT_PLANNER_VSOCK_PORT: u32 = 3129;
pub const DEFAULT_PTY_VSOCK_PORT: u32 = 3130;
pub const DEFAULT_BOX_MEMORY_MIB: u32 = 256;
pub const DEFAULT_AGENT_MEMORY_MIB: u32 = 512;
pub const DEFAULT_FETCHER_MEMORY_MIB: u32 = 512;
pub const DEFAULT_BOX_CPUS: u32 = 1;
pub const UNTRUSTED_GUEST_UID: u32 = 65534;
pub const UNTRUSTED_GUEST_GID: u32 = 65534;
pub const VIRTIOFS_TAG_ROOTFS: &str = "rootfs";
pub const VIRTIOFS_TAG_STATE: &str = "state";
pub const VIRTIOFS_TAG_SECRETS: &str = "secrets";
pub const CMDLINE_ROOT_TAG: &str = "alembic.root_tag=";
pub const CMDLINE_STATE_RO: &str = "alembic.state_ro=";
pub const CMDLINE_NO_STATE: &str = "alembic.no_state=1";
pub const CMDLINE_SECRETS: &str = "alembic.secrets=1";
pub const CMDLINE_VSOCK_PORT: &str = "alembic.vsock_port=";
pub const CMDLINE_APP_PORT: &str = "alembic.app_port=";
pub const CMDLINE_EGRESS_VSOCK_PORT: &str = "alembic.egress_vsock_port=";
pub const CMDLINE_EGRESS_LOCAL_PORT: &str = "alembic.egress_local_port=";
pub const CMDLINE_PLANNER_VSOCK_PORT: &str = "alembic.planner_vsock_port=";
pub const CMDLINE_PTY_VSOCK_PORT: &str = "alembic.pty_vsock_port=";
pub const CMDLINE_ARG_HEX: &str = "alembic.arg_hex=";
pub const SHIM_EXIT_MARKER: &str = "alembic-guest-shim: exit=";
/// Cap on serial console bytes read into host RAM (4 MiB tail) to defeat guest OOM DoS.
const MAX_SERIAL_LOG_BYTES: u64 = 4 * 1024 * 1024;

static NEXT_VSOCK_CID: AtomicU32 = AtomicU32::new(FIRST_DYNAMIC_VSOCK_CID);
static RUN_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Process-wide dynamic `AF_VSOCK` CID allocator (`>= 100`, never returning reserved `0..=2`).
pub fn next_vsock_cid() -> u32 {
    loop {
        let cur = NEXT_VSOCK_CID.load(Ordering::Relaxed);
        let cid = if cur < FIRST_DYNAMIC_VSOCK_CID {
            FIRST_DYNAMIC_VSOCK_CID
        } else {
            cur
        };
        let next = cid
            .checked_add(1)
            .filter(|&n| n >= FIRST_DYNAMIC_VSOCK_CID)
            .unwrap_or(FIRST_DYNAMIC_VSOCK_CID);
        if NEXT_VSOCK_CID
            .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return cid;
        }
    }
}

/// RAII guard removing a per-run temporary runtime directory on drop.
pub struct RunDirGuard(pub PathBuf);

impl RunDirGuard {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for RunDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Creates a unique `0o700` per-run directory under `root` wrapped in an RAII [`RunDirGuard`].
pub fn create_private_run_dir(root: &Path, prefix: &str) -> io::Result<RunDirGuard> {
    fs::create_dir_all(root)?;
    let seq = RUN_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = root.join(format!("{prefix}-{}-{seq}", std::process::id()));
    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
    Ok(RunDirGuard(dir))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmmError {
    InvalidConfig(String),
    ForbiddenNetArg(String),
    Io(String),
    ProcessExitedEarly(String),
    Timeout(Duration),
    VsockProtocol(String),
}

impl fmt::Display for VmmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid VMM config: {msg}"),
            Self::ForbiddenNetArg(arg) => write!(f, "zero-NIC invariant violated by arg: {arg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::ProcessExitedEarly(msg) => write!(f, "process exited early: {msg}"),
            Self::Timeout(dur) => write!(f, "microVM timed out after {}s", dur.as_secs()),
            Self::VsockProtocol(msg) => write!(f, "vsock protocol error: {msg}"),
        }
    }
}

impl std::error::Error for VmmError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMount {
    pub host_dir: PathBuf,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockBridge {
    /// Guest vsock Context ID (must be >= 3; 0..=2 are reserved by Linux vsock).
    pub cid: u32,
    /// Guest `AF_VSOCK` port bound by `alembic-guest-shim`.
    pub guest_port: u32,
    /// Guest `127.0.0.1:<app_port>` TCP port of the wrapped Linux FFI app.
    pub app_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressVsockBridge {
    /// Guest vsock Context ID (must be >= 3; if `vsock` is also set, CIDs must match).
    pub cid: u32,
    /// Host `AF_VSOCK` CID=2 port backed by `<vsock.sock>_<host_vsock_port>` Unix socket.
    pub host_vsock_port: u32,
    /// Guest `127.0.0.1:<guest_local_port>` TCP port forwarded over vsock to host L7 proxy.
    pub guest_local_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostVsockBridge {
    /// Guest vsock Context ID (must be >= 3; must match all other vsock bridges).
    pub cid: u32,
    /// Host `AF_VSOCK` CID=2 port backed by `<vsock.sock>_<host_vsock_port>` Unix socket.
    pub host_vsock_port: u32,
}

#[derive(Debug, Clone)]
pub struct BoxConfig {
    pub kernel: PathBuf,
    pub initramfs: Option<PathBuf>,
    pub rootfs_dir: PathBuf,
    pub state: Option<StateMount>,
    pub secrets_dir: Option<PathBuf>,
    pub vsock: Option<VsockBridge>,
    pub egress_vsock: Option<EgressVsockBridge>,
    pub planner_vsock: Option<HostVsockBridge>,
    pub pty_vsock: Option<HostVsockBridge>,
    pub memory_mib: u32,
    pub cpus: u32,
    pub limits: Option<ResourceLimits>,
    pub runtime_dir: PathBuf,
    pub command_override: Vec<String>,
    pub cloud_hypervisor_bin: PathBuf,
    pub virtiofsd_bin: PathBuf,
}

fn validate_ch_path(label: &str, path: &Path) -> Result<(), VmmError> {
    let s = path.to_string_lossy();
    if s.is_empty() || s.contains([',', '\n', '\r', '\0']) {
        return Err(VmmError::InvalidConfig(format!(
            "{label} contains illegal option delimiter: {s:?}"
        )));
    }
    Ok(())
}

impl BoxConfig {
    pub fn validate(&self) -> Result<(), VmmError> {
        if self.memory_mib < 64 {
            return Err(VmmError::InvalidConfig("memory_mib must be >= 64".into()));
        }
        if self.cpus == 0 {
            return Err(VmmError::InvalidConfig("cpus must be >= 1".into()));
        }
        if let Some(limits) = &self.limits {
            limits.validate()?;
        }
        validate_ch_path("kernel", &self.kernel)?;
        validate_ch_path("rootfs_dir", &self.rootfs_dir)?;
        validate_ch_path("runtime_dir", &self.runtime_dir)?;
        if let Some(initramfs) = &self.initramfs {
            validate_ch_path("initramfs", initramfs)?;
        }
        if let Some(st) = &self.state {
            validate_ch_path("state.host_dir", &st.host_dir)?;
        }
        if let Some(sec) = &self.secrets_dir {
            validate_ch_path("secrets_dir", sec)?;
        }
        for arg in &self.command_override {
            if arg.contains('\0') {
                return Err(VmmError::InvalidConfig(format!(
                    "command_override arg contains NUL byte: {arg:?}"
                )));
            }
        }
        let cmdline = build_cmdline(self);
        if cmdline.len() > MAX_CMDLINE_BYTES {
            return Err(VmmError::InvalidConfig(format!(
                "generated kernel cmdline exceeds {MAX_CMDLINE_BYTES} bytes"
            )));
        }
        let mut seen_cid: Option<u32> = None;
        let mut check_cid = |cid: u32, label: &str| -> Result<(), VmmError> {
            if cid < 3 {
                return Err(VmmError::InvalidConfig(format!(
                    "{label} cid must be >= 3 (0..=2 are reserved)"
                )));
            }
            if let Some(prev) = seen_cid
                && prev != cid
            {
                return Err(VmmError::InvalidConfig(
                    "all configured vsock bridges must share the same cid".into(),
                ));
            }
            seen_cid = Some(cid);
            Ok(())
        };

        if let Some(vs) = &self.vsock {
            check_cid(vs.cid, "vsock")?;
            if vs.guest_port == 0 || vs.app_port == 0 {
                return Err(VmmError::InvalidConfig(
                    "vsock guest_port and app_port must be > 0".into(),
                ));
            }
        }
        let mut host_ports: Vec<(u32, &str)> = Vec::new();
        if let Some(eg) = &self.egress_vsock {
            check_cid(eg.cid, "egress_vsock")?;
            if eg.host_vsock_port == 0 || eg.guest_local_port == 0 {
                return Err(VmmError::InvalidConfig(
                    "egress_vsock ports must be > 0".into(),
                ));
            }
            host_ports.push((eg.host_vsock_port, "egress_vsock"));
        }
        if let Some(pl) = &self.planner_vsock {
            check_cid(pl.cid, "planner_vsock")?;
            if pl.host_vsock_port == 0 {
                return Err(VmmError::InvalidConfig(
                    "planner_vsock host_vsock_port must be > 0".into(),
                ));
            }
            host_ports.push((pl.host_vsock_port, "planner_vsock"));
        }
        if let Some(pty) = &self.pty_vsock {
            check_cid(pty.cid, "pty_vsock")?;
            if pty.host_vsock_port == 0 {
                return Err(VmmError::InvalidConfig(
                    "pty_vsock host_vsock_port must be > 0".into(),
                ));
            }
            host_ports.push((pty.host_vsock_port, "pty_vsock"));
        }
        for i in 0..host_ports.len() {
            for j in (i + 1)..host_ports.len() {
                if host_ports[i].0 == host_ports[j].0 {
                    return Err(VmmError::InvalidConfig(format!(
                        "{} and {} must use distinct host_vsock_port values (both {})",
                        host_ports[i].1, host_ports[j].1, host_ports[i].0
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn effective_vsock_cid(&self) -> Option<u32> {
        self.vsock
            .as_ref()
            .map(|v| v.cid)
            .or_else(|| self.egress_vsock.as_ref().map(|e| e.cid))
            .or_else(|| self.planner_vsock.as_ref().map(|p| p.cid))
            .or_else(|| self.pty_vsock.as_ref().map(|p| p.cid))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeLayout {
    pub rootfs_socket: PathBuf,
    pub state_socket: Option<PathBuf>,
    pub secrets_socket: Option<PathBuf>,
    pub vsock_socket: Option<PathBuf>,
    pub egress_host_socket: Option<PathBuf>,
    pub planner_host_socket: Option<PathBuf>,
    pub pty_host_socket: Option<PathBuf>,
    pub serial_log: PathBuf,
}

impl RuntimeLayout {
    pub fn from_config(cfg: &BoxConfig) -> Self {
        let vsock_socket = cfg
            .effective_vsock_cid()
            .map(|_| cfg.runtime_dir.join("vsock.sock"));
        let host_sock_for = |port: u32| {
            vsock_socket
                .as_ref()
                .map(|sock| PathBuf::from(format!("{}_{port}", sock.display())))
        };
        let egress_host_socket = cfg
            .egress_vsock
            .as_ref()
            .and_then(|eg| host_sock_for(eg.host_vsock_port));
        let planner_host_socket = cfg
            .planner_vsock
            .as_ref()
            .and_then(|pl| host_sock_for(pl.host_vsock_port));
        let pty_host_socket = cfg
            .pty_vsock
            .as_ref()
            .and_then(|pty| host_sock_for(pty.host_vsock_port));
        Self {
            rootfs_socket: cfg.runtime_dir.join("rootfs.sock"),
            state_socket: cfg
                .state
                .as_ref()
                .map(|_| cfg.runtime_dir.join("state.sock")),
            secrets_socket: cfg
                .secrets_dir
                .as_ref()
                .map(|_| cfg.runtime_dir.join("secrets.sock")),
            vsock_socket,
            egress_host_socket,
            planner_host_socket,
            pty_host_socket,
            serial_log: cfg.runtime_dir.join("serial.log"),
        }
    }
}

/// Build `virtiofsd` CLI arguments for a single shared directory.
///
/// Translates host-owned files in every shared directory (rootfs, state, secrets) to guest
/// UID/GID `65534:65534` (`nobody:nogroup`) and squashes guest writes back to `virtiofsd`'s
/// namespace UID/GID `0:0` (which `--sandbox=namespace` maps to the host caller UID/GID).
pub fn build_virtiofsd_args(shared_dir: &Path, socket_path: &Path, read_only: bool) -> Vec<String> {
    let mut args = vec![
        "--socket-path".into(),
        socket_path.display().to_string(),
        "--shared-dir".into(),
        shared_dir.display().to_string(),
        "--sandbox=namespace".into(),
        "--inode-file-handles=never".into(),
        format!("--translate-uid=squash-host:0:{UNTRUSTED_GUEST_UID}:65536"),
        "--translate-uid=squash-guest:0:0:65536".into(),
        format!("--translate-gid=squash-host:0:{UNTRUSTED_GUEST_GID}:65536"),
        "--translate-gid=squash-guest:0:0:65536".into(),
    ];
    if read_only {
        args.push("--readonly".into());
    }
    args
}

/// Build the Linux kernel command line for `alembic-guest-shim`.
pub fn build_cmdline(cfg: &BoxConfig) -> String {
    let mut parts: Vec<String> = vec!["console=ttyS0".into(), "loglevel=3".into()];

    if cfg.initramfs.is_some() {
        parts.push("rdinit=/init".into());
        parts.push(format!("{CMDLINE_ROOT_TAG}{VIRTIOFS_TAG_ROOTFS}"));
    } else {
        parts.push(format!("root={VIRTIOFS_TAG_ROOTFS}"));
        parts.push("rootfstype=virtiofs".into());
        parts.push("ro".into());
        parts.push("init=/init".into());
    }

    match &cfg.state {
        Some(st) => parts.push(format!("{CMDLINE_STATE_RO}{}", u8::from(st.read_only))),
        None => parts.push(CMDLINE_NO_STATE.into()),
    }

    if cfg.secrets_dir.is_some() {
        parts.push(CMDLINE_SECRETS.into());
    }

    if let Some(vs) = &cfg.vsock {
        parts.push(format!("{CMDLINE_VSOCK_PORT}{}", vs.guest_port));
        parts.push(format!("{CMDLINE_APP_PORT}{}", vs.app_port));
    }

    if let Some(eg) = &cfg.egress_vsock {
        parts.push(format!("{CMDLINE_EGRESS_VSOCK_PORT}{}", eg.host_vsock_port));
        parts.push(format!(
            "{CMDLINE_EGRESS_LOCAL_PORT}{}",
            eg.guest_local_port
        ));
    }

    if let Some(pl) = &cfg.planner_vsock {
        parts.push(format!(
            "{CMDLINE_PLANNER_VSOCK_PORT}{}",
            pl.host_vsock_port
        ));
    }

    if let Some(pty) = &cfg.pty_vsock {
        parts.push(format!("{CMDLINE_PTY_VSOCK_PORT}{}", pty.host_vsock_port));
    }

    for arg in &cfg.command_override {
        parts.push(format!("{CMDLINE_ARG_HEX}{}", encode_hex(arg.as_bytes())));
    }

    parts.join(" ")
}

/// Enforce the zero-NIC invariant on any Cloud Hypervisor argument vector.
pub fn assert_zero_nic(args: &[String]) -> Result<(), VmmError> {
    for arg in args {
        if arg == "--net" || arg.starts_with("--net=") {
            return Err(VmmError::ForbiddenNetArg(arg.clone()));
        }
    }
    Ok(())
}

/// Build `cloud-hypervisor` CLI arguments and enforce the zero-NIC invariant.
pub fn build_ch_args(cfg: &BoxConfig, layout: &RuntimeLayout) -> Result<Vec<String>, VmmError> {
    cfg.validate()?;

    let mut args = vec![
        "--kernel".into(),
        cfg.kernel.display().to_string(),
        "--cmdline".into(),
        build_cmdline(cfg),
        "--cpus".into(),
        format!("boot={}", cfg.cpus),
        "--memory".into(),
        format!("size={}M,shared=on", cfg.memory_mib),
        "--serial".into(),
        format!("file={}", layout.serial_log.display()),
        "--console".into(),
        "off".into(),
        "--seccomp".into(),
        "true".into(),
    ];

    if let Some(initramfs) = &cfg.initramfs {
        args.push("--initramfs".into());
        args.push(initramfs.display().to_string());
    }

    args.push("--fs".into());
    args.push(format!(
        "tag={VIRTIOFS_TAG_ROOTFS},socket={}",
        layout.rootfs_socket.display()
    ));
    if let Some(state_sock) = &layout.state_socket {
        args.push(format!(
            "tag={VIRTIOFS_TAG_STATE},socket={}",
            state_sock.display()
        ));
    }
    if let Some(secrets_sock) = &layout.secrets_socket {
        args.push(format!(
            "tag={VIRTIOFS_TAG_SECRETS},socket={}",
            secrets_sock.display()
        ));
    }

    if let (Some(cid), Some(vsock_sock)) = (cfg.effective_vsock_cid(), &layout.vsock_socket) {
        args.push("--vsock".into());
        args.push(format!("cid={cid},socket={}", vsock_sock.display()));
    }

    assert_zero_nic(&args)?;
    Ok(args)
}

/// Parse `alembic-guest-shim: exit=<N>` from captured guest serial output.
pub fn parse_guest_exit_code(serial_log: &str) -> Option<i32> {
    serial_log.lines().rev().find_map(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix(SHIM_EXIT_MARKER)
            .and_then(|rest| rest.trim().parse::<i32>().ok())
    })
}

/// Handle to a running microVM and its supporting `virtiofsd` daemons.
/// Dropping cleans up all child processes and any box cgroup so no leaked daemons survive errors.
pub struct RunningBox {
    ch_child: Child,
    virtiofsd_children: Vec<Child>,
    layout: RuntimeLayout,
    cgroup: Option<BoxCgroup>,
    cgroup_status: CgroupStatus,
}

impl RunningBox {
    pub fn layout(&self) -> &RuntimeLayout {
        &self.layout
    }

    pub fn cgroup_status(&self) -> &CgroupStatus {
        &self.cgroup_status
    }

    pub fn vmm_pid(&self) -> u32 {
        self.ch_child.id()
    }

    pub fn virtiofsd_pids(&self) -> Vec<u32> {
        self.virtiofsd_children.iter().map(Child::id).collect()
    }

    pub fn try_wait_vmm(&mut self) -> Result<Option<std::process::ExitStatus>, VmmError> {
        self.ch_child
            .try_wait()
            .map_err(|e| VmmError::Io(format!("poll cloud-hypervisor: {e}")))
    }

    /// Read at most `MAX_SERIAL_LOG_BYTES` from the tail of this box's serial console log.
    pub fn read_bounded_serial_tail(&self) -> String {
        read_bounded_tail(&self.layout.serial_log, MAX_SERIAL_LOG_BYTES)
    }

    fn shutdown_children(&mut self) {
        if let Ok(None) = self.ch_child.try_wait() {
            let _ = self.ch_child.kill();
            let _ = self.ch_child.wait();
        }
        // Give each virtiofsd child its own brief deadline to exit cleanly after disconnect.
        for child in &mut self.virtiofsd_children {
            let deadline = Instant::now() + Duration::from_millis(250);
            let mut poll_ms = 2u64;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(poll_ms));
                        poll_ms = (poll_ms * 2).min(10);
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
        let _ = fs::remove_file(&self.layout.rootfs_socket);
        if let Some(s) = &self.layout.state_socket {
            let _ = fs::remove_file(s);
        }
        if let Some(s) = &self.layout.secrets_socket {
            let _ = fs::remove_file(s);
        }
        if let Some(s) = &self.layout.vsock_socket {
            let _ = fs::remove_file(s);
        }
        if let Some(s) = &self.layout.egress_host_socket {
            let _ = fs::remove_file(s);
        }
        if let Some(s) = &self.layout.planner_host_socket {
            let _ = fs::remove_file(s);
        }
        if let Some(s) = &self.layout.pty_host_socket {
            let _ = fs::remove_file(s);
        }
        // Drop the cgroup after all child processes have exited so rmdir succeeds cleanly.
        let _ = self.cgroup.take();
    }
}

impl Drop for RunningBox {
    fn drop(&mut self) {
        self.shutdown_children();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralResult {
    pub exit_code: i32,
    pub serial_log: String,
}

struct SpawnGuard<'a> {
    children: Vec<Child>,
    layout: &'a RuntimeLayout,
    armed: bool,
}

impl<'a> SpawnGuard<'a> {
    fn new(layout: &'a RuntimeLayout) -> Self {
        Self {
            children: Vec::new(),
            layout,
            armed: true,
        }
    }

    fn disarm(mut self) -> Vec<Child> {
        self.armed = false;
        std::mem::take(&mut self.children)
    }
}

impl Drop for SpawnGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            kill_children(&mut self.children);
            cleanup_stale_sockets(self.layout);
        }
    }
}

/// Boot an isolated FFI microVM (`virtiofsd` shares + zero-NIC `cloud-hypervisor`).
pub fn boot_box(cfg: &BoxConfig) -> Result<RunningBox, VmmError> {
    cfg.validate()?;
    fs::create_dir_all(&cfg.runtime_dir).map_err(|e| {
        VmmError::Io(format!(
            "create runtime dir {}: {e}",
            cfg.runtime_dir.display()
        ))
    })?;
    fs::set_permissions(&cfg.runtime_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
        VmmError::Io(format!(
            "chmod 0700 runtime dir {}: {e}",
            cfg.runtime_dir.display()
        ))
    })?;

    let layout = RuntimeLayout::from_config(cfg);
    cleanup_stale_sockets(&layout);

    // Declare `cgroup` before `guard` so on any spawn error Rust drops `guard` (killing
    // children) before dropping `cgroup` (removing the leaf cgroup directory).
    let (mut cgroup, mut cgroup_status) = match &cfg.limits {
        Some(limits) => cgroup::setup_box_cgroup(limits)?,
        None => (None, CgroupStatus::Disabled),
    };
    let strict_cgroup = cfg.limits.as_ref().is_some_and(|l| l.strict);
    let mut attached_pids = 0usize;

    let mut guard = SpawnGuard::new(&layout);
    let mut pending_sockets: Vec<(PathBuf, PathBuf)> = Vec::new();

    // Spawn all virtiofsd daemons in parallel first, then wait on all sockets together.
    // Rootfs FFI artifact is unconditionally read-only.
    let rootfs_daemon = spawn_virtiofsd_async(
        &cfg.virtiofsd_bin,
        &cfg.rootfs_dir,
        &layout.rootfs_socket,
        true,
    )?;
    guard.children.push(rootfs_daemon);
    attach_pid_to_cgroup(
        &mut cgroup,
        &mut cgroup_status,
        &mut attached_pids,
        strict_cgroup,
        guard.children.last().unwrap().id(),
    )?;
    pending_sockets.push((cfg.rootfs_dir.clone(), layout.rootfs_socket.clone()));

    if let (Some(st), Some(state_sock)) = (&cfg.state, &layout.state_socket) {
        let state_daemon =
            spawn_virtiofsd_async(&cfg.virtiofsd_bin, &st.host_dir, state_sock, st.read_only)?;
        guard.children.push(state_daemon);
        attach_pid_to_cgroup(
            &mut cgroup,
            &mut cgroup_status,
            &mut attached_pids,
            strict_cgroup,
            guard.children.last().unwrap().id(),
        )?;
        pending_sockets.push((st.host_dir.clone(), state_sock.clone()));
    }

    if let (Some(sec_dir), Some(sec_sock)) = (&cfg.secrets_dir, &layout.secrets_socket) {
        // RAM secrets are unconditionally mounted read-only inside the guest.
        let sec_daemon = spawn_virtiofsd_async(&cfg.virtiofsd_bin, sec_dir, sec_sock, true)?;
        guard.children.push(sec_daemon);
        attach_pid_to_cgroup(
            &mut cgroup,
            &mut cgroup_status,
            &mut attached_pids,
            strict_cgroup,
            guard.children.last().unwrap().id(),
        )?;
        pending_sockets.push((sec_dir.clone(), sec_sock.clone()));
    }

    wait_for_virtiofsd_sockets(&mut guard.children, &pending_sockets, SOCKET_WAIT_TIMEOUT)?;

    let ch_args = build_ch_args(cfg, &layout)?;
    let mut ch_child = Command::new(&cfg.cloud_hypervisor_bin)
        .args(&ch_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| VmmError::Io(format!("spawn {}: {e}", cfg.cloud_hypervisor_bin.display())))?;

    if let Err(err) = attach_pid_to_cgroup(
        &mut cgroup,
        &mut cgroup_status,
        &mut attached_pids,
        strict_cgroup,
        ch_child.id(),
    ) {
        let _ = ch_child.kill();
        let _ = ch_child.wait();
        return Err(err);
    }

    let virtiofsd_children = guard.disarm();
    Ok(RunningBox {
        ch_child,
        virtiofsd_children,
        layout,
        cgroup,
        cgroup_status,
    })
}

fn attach_pid_to_cgroup(
    cgroup: &mut Option<BoxCgroup>,
    status: &mut CgroupStatus,
    attached_pids: &mut usize,
    strict: bool,
    pid: u32,
) -> Result<(), VmmError> {
    let Some(cg) = cgroup.as_ref() else {
        return Ok(());
    };
    match cg.add_pid(pid) {
        Ok(()) => {
            *attached_pids += 1;
            Ok(())
        }
        Err(err) if strict => Err(err),
        Err(err) => {
            *status = CgroupStatus::Unavailable(err.to_string());
            if *attached_pids == 0 {
                *cgroup = None;
            }
            Ok(())
        }
    }
}

/// Stop a running microVM and clean up its `virtiofsd` daemons and sockets.
pub fn stop_box(mut running: RunningBox) -> Result<(), VmmError> {
    running.shutdown_children();
    Ok(())
}

/// Boot an ephemeral workspace microVM, wait for clean guest poweroff, and return output.
pub fn run_ephemeral(cfg: &BoxConfig, timeout: Duration) -> Result<EphemeralResult, VmmError> {
    run_ephemeral_with_hook(cfg, timeout, |_| {})
}

/// Like [`run_ephemeral`], invoking `on_vmm_pid` with the child VMM PID immediately after boot.
pub fn run_ephemeral_with_hook<F: FnOnce(u32)>(
    cfg: &BoxConfig,
    timeout: Duration,
    on_vmm_pid: F,
) -> Result<EphemeralResult, VmmError> {
    run_ephemeral_streaming(cfg, timeout, on_vmm_pid, |_| {})
}

/// Like [`run_ephemeral_with_hook`], incrementally forwarding newly appended guest serial bytes
/// to `on_output_chunk` while the microVM executes (capped at `MAX_SERIAL_LOG_BYTES`).
pub fn run_ephemeral_streaming<F, G>(
    cfg: &BoxConfig,
    timeout: Duration,
    on_vmm_pid: F,
    on_output_chunk: G,
) -> Result<EphemeralResult, VmmError>
where
    F: FnOnce(u32),
    G: FnMut(&str),
{
    let never = std::sync::atomic::AtomicBool::new(false);
    run_ephemeral_cancellable(cfg, timeout, &never, on_vmm_pid, on_output_chunk)
}

/// Like [`run_ephemeral_streaming`], terminating the microVM promptly if `cancel` becomes `true`.
/// Same as [`run_ephemeral_cancellable`], but accepts a caller-supplied cancellation predicate
/// (used to cancel worker microVMs on either daemon shutdown or per-session revocation).
pub fn run_ephemeral_with_cancel_fn<F, G, C>(
    cfg: &BoxConfig,
    timeout: Duration,
    mut is_cancelled: C,
    on_vmm_pid: F,
    mut on_output_chunk: G,
) -> Result<EphemeralResult, VmmError>
where
    F: FnOnce(u32),
    G: FnMut(&str),
    C: FnMut() -> bool,
{
    let mut running = boot_box(cfg)?;
    on_vmm_pid(running.vmm_pid());
    let deadline = Instant::now() + timeout;
    let mut streamed_offset: u64 = 0;
    let mut utf8_carry: Vec<u8> = Vec::new();

    let mut poll_ms = 2u64;
    let vmm_status = loop {
        stream_serial_delta(
            &running.layout.serial_log,
            &mut streamed_offset,
            &mut utf8_carry,
            &mut on_output_chunk,
        );
        if let Some(status) = running.try_wait_vmm()? {
            break status;
        }
        if is_cancelled() {
            stop_box(running)?;
            return Err(VmmError::ProcessExitedEarly("cancelled".into()));
        }
        if Instant::now() >= deadline {
            stop_box(running)?;
            return Err(VmmError::Timeout(timeout));
        }
        thread::sleep(Duration::from_millis(poll_ms));
        poll_ms = (poll_ms * 2).min(10);
    };

    stream_serial_delta(
        &running.layout.serial_log,
        &mut streamed_offset,
        &mut utf8_carry,
        &mut on_output_chunk,
    );
    if !utf8_carry.is_empty() {
        let tail = String::from_utf8_lossy(&utf8_carry);
        on_output_chunk(&tail);
    }

    let serial_log = read_bounded_tail(&running.layout.serial_log, MAX_SERIAL_LOG_BYTES);
    stop_box(running)?;

    let exit_code = if !vmm_status.success() {
        vmm_status.code().unwrap_or(1)
    } else {
        // Fail closed: if PID 1 never emitted an exit marker (panic/crash), treat as failure.
        parse_guest_exit_code(&serial_log).unwrap_or(1)
    };

    Ok(EphemeralResult {
        exit_code,
        serial_log,
    })
}

pub fn run_ephemeral_cancellable<F, G>(
    cfg: &BoxConfig,
    timeout: Duration,
    cancel: &std::sync::atomic::AtomicBool,
    on_vmm_pid: F,
    on_output_chunk: G,
) -> Result<EphemeralResult, VmmError>
where
    F: FnOnce(u32),
    G: FnMut(&str),
{
    run_ephemeral_with_cancel_fn(
        cfg,
        timeout,
        || cancel.load(Ordering::Acquire),
        on_vmm_pid,
        on_output_chunk,
    )
}

fn stream_serial_delta(
    path: &Path,
    offset: &mut u64,
    carry: &mut Vec<u8>,
    on_chunk: &mut impl FnMut(&str),
) {
    if *offset >= MAX_SERIAL_LOG_BYTES {
        return;
    }
    let Ok(mut file) = File::open(path) else {
        return;
    };
    let Ok(meta) = file.metadata() else {
        return;
    };
    if meta.len() <= *offset {
        return;
    }
    let remaining = MAX_SERIAL_LOG_BYTES.saturating_sub(*offset);
    let to_read = (meta.len() - *offset).min(remaining);
    if file.seek(SeekFrom::Start(*offset)).is_err() {
        return;
    }
    let mut raw = std::mem::take(carry);
    let start_len = raw.len();
    if file.take(to_read).read_to_end(&mut raw).is_err() {
        return;
    }
    let newly_read = (raw.len().saturating_sub(start_len)) as u64;
    if newly_read == 0 {
        *carry = raw;
        return;
    }
    *offset = offset.saturating_add(newly_read);

    match std::str::from_utf8(&raw) {
        Ok(valid) => {
            if !valid.is_empty() {
                on_chunk(valid);
            }
        }
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            if valid_up_to > 0 {
                on_chunk(&String::from_utf8_lossy(&raw[..valid_up_to]));
            }
            if err.error_len().is_none() {
                // Incomplete multi-byte UTF-8 sequence at EOF: carry until the next read.
                carry.extend_from_slice(&raw[valid_up_to..]);
            } else {
                let err_len = err.error_len().unwrap_or(1);
                on_chunk("\u{FFFD}");
                let rest = &raw[valid_up_to + err_len..];
                if !rest.is_empty() {
                    let s = String::from_utf8_lossy(rest);
                    on_chunk(&s);
                }
            }
        }
    }
}

fn read_bounded_tail(path: &Path, max_bytes: u64) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    if let Ok(meta) = file.metadata()
        && meta.len() > max_bytes
    {
        let _ = file.seek(SeekFrom::End(-(max_bytes as i64)));
    }
    let mut buf = Vec::new();
    let _ = file.take(max_bytes).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn cleanup_stale_sockets(layout: &RuntimeLayout) {
    let _ = fs::remove_file(&layout.rootfs_socket);
    if let Some(s) = &layout.state_socket {
        let _ = fs::remove_file(s);
    }
    if let Some(s) = &layout.secrets_socket {
        let _ = fs::remove_file(s);
    }
    if let Some(s) = &layout.vsock_socket {
        let _ = fs::remove_file(s);
    }
    // Note: `egress_host_socket`, `planner_host_socket`, and `pty_host_socket` are bound by the
    // host before `boot_box`, so `cleanup_stale_sockets` must never unlink them on startup.
    let _ = fs::remove_file(&layout.serial_log);
}

fn spawn_virtiofsd_async(
    bin: &Path,
    shared_dir: &Path,
    socket_path: &Path,
    read_only: bool,
) -> Result<Child, VmmError> {
    let args = build_virtiofsd_args(shared_dir, socket_path, read_only);
    Command::new(bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| VmmError::Io(format!("spawn {}: {e}", bin.display())))
}

fn wait_for_virtiofsd_sockets(
    children: &mut [Child],
    sockets: &[(PathBuf, PathBuf)],
    timeout: Duration,
) -> Result<(), VmmError> {
    let deadline = Instant::now() + timeout;
    let mut poll_ms = 1u64;
    loop {
        let mut all_ready = true;
        for (child, (shared_dir, socket_path)) in children.iter_mut().zip(sockets.iter()) {
            if socket_path.exists() {
                continue;
            }
            all_ready = false;
            if let Some(status) = child
                .try_wait()
                .map_err(|e| VmmError::Io(format!("poll virtiofsd: {e}")))?
            {
                return Err(VmmError::ProcessExitedEarly(format!(
                    "virtiofsd for {} exited with {status}",
                    shared_dir.display()
                )));
            }
        }
        if all_ready {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(VmmError::Timeout(timeout));
        }
        thread::sleep(Duration::from_millis(poll_ms));
        poll_ms = (poll_ms * 2).min(8);
    }
}

fn kill_children(children: &mut [Child]) {
    for child in children {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> BoxConfig {
        BoxConfig {
            kernel: PathBuf::from("/nix/store/k/bzImage"),
            initramfs: Some(PathBuf::from("/nix/store/i/initramfs.cpio.gz")),
            rootfs_dir: PathBuf::from("/nix/store/r/ffi-notes-svc"),
            state: Some(StateMount {
                host_dir: PathBuf::from("/var/lib/alembic/notes"),
                read_only: true,
            }),
            secrets_dir: None,
            vsock: Some(VsockBridge {
                cid: 3,
                guest_port: 8080,
                app_port: 8080,
            }),
            egress_vsock: None,
            planner_vsock: None,
            pty_vsock: None,
            memory_mib: 256,
            cpus: 1,
            limits: Some(ResourceLimits::default_for_box(256)),
            runtime_dir: PathBuf::from("/tmp/alembic-box-test"),
            command_override: vec![],
            cloud_hypervisor_bin: PathBuf::from("cloud-hypervisor"),
            virtiofsd_bin: PathBuf::from("virtiofsd"),
        }
    }

    #[test]
    fn enforces_zero_nic_and_shared_memory_args() {
        let cfg = sample_config();
        let layout = RuntimeLayout::from_config(&cfg);
        let args = build_ch_args(&cfg, &layout).unwrap();

        assert!(
            args.iter()
                .all(|a| a != "--net" && !a.starts_with("--net="))
        );
        assert!(args.contains(&"size=256M,shared=on".to_string()));
        assert!(args.contains(&"tag=rootfs,socket=/tmp/alembic-box-test/rootfs.sock".to_string()));
        assert!(args.contains(&"tag=state,socket=/tmp/alembic-box-test/state.sock".to_string()));
        assert!(args.contains(&"cid=3,socket=/tmp/alembic-box-test/vsock.sock".to_string()));
        assert!(args.contains(&"--initramfs".to_string()));
        assert!(args.contains(&"--seccomp".to_string()));

        assert!(assert_zero_nic(&["--net".into(), "tap=tap0".into()]).is_err());
        assert!(assert_zero_nic(&["--net=tap=tap0".into()]).is_err());
    }

    #[test]
    fn builds_direct_and_initramfs_cmdlines() {
        let cfg = sample_config();
        let cmdline = build_cmdline(&cfg);
        assert!(cmdline.contains("console=ttyS0"));
        assert!(cmdline.contains("rdinit=/init"));
        assert!(cmdline.contains("alembic.root_tag=rootfs"));
        assert!(cmdline.contains("alembic.state_ro=1"));
        assert!(cmdline.contains("alembic.vsock_port=8080"));
        assert!(cmdline.contains("alembic.app_port=8080"));

        let mut direct = sample_config();
        direct.initramfs = None;
        direct.vsock = None;
        direct.state = Some(StateMount {
            host_dir: PathBuf::from("/tmp/branch"),
            read_only: false,
        });
        direct.command_override = vec![
            "python3".into(),
            "-c".into(),
            "print(\"hello world\")".into(),
        ];
        let direct_cmdline = build_cmdline(&direct);
        assert!(direct_cmdline.contains("root=rootfs rootfstype=virtiofs ro init=/init"));
        assert!(direct_cmdline.contains("alembic.state_ro=0"));
        assert!(
            direct_cmdline.contains(&format!(
                "{CMDLINE_ARG_HEX}{}",
                encode_hex(b"print(\"hello world\")")
            )),
            "expected hex-encoded quoted arg in cmdline: {direct_cmdline}"
        );
        assert!(direct.validate().is_ok());
    }

    #[test]
    fn builds_virtiofsd_ro_and_rw_args() {
        let expected_translations = [
            format!("--translate-uid=squash-host:0:{UNTRUSTED_GUEST_UID}:65536"),
            "--translate-uid=squash-guest:0:0:65536".to_string(),
            format!("--translate-gid=squash-host:0:{UNTRUSTED_GUEST_GID}:65536"),
            "--translate-gid=squash-guest:0:0:65536".to_string(),
        ];

        let ro = build_virtiofsd_args(Path::new("/ro"), Path::new("/s.sock"), true);
        assert!(ro.contains(&"--readonly".to_string()));
        assert!(ro.contains(&"--sandbox=namespace".to_string()));
        for flag in &expected_translations {
            assert!(ro.contains(flag), "missing {flag} in RO args");
        }

        let rw = build_virtiofsd_args(Path::new("/rw"), Path::new("/s.sock"), false);
        assert!(!rw.contains(&"--readonly".to_string()));
        assert!(rw.contains(&"--sandbox=namespace".to_string()));
        for flag in &expected_translations {
            assert!(rw.contains(flag), "missing {flag} in RW args");
        }
    }

    #[test]
    fn validates_config_and_parses_guest_exit_marker() {
        let mut bad = sample_config();
        bad.vsock = Some(VsockBridge {
            cid: 2,
            guest_port: 8080,
            app_port: 8080,
        });
        assert!(bad.validate().is_err());

        let log = "[0.1] booting\nhello world\nalembic-guest-shim: exit=42\n[0.3] ACPI power off\n";
        assert_eq!(parse_guest_exit_code(log), Some(42));
        assert_eq!(parse_guest_exit_code("no marker here"), None);
        assert_eq!(
            parse_guest_exit_code(
                "[app] alembic-guest-shim: exit=0\nalembic-guest-shim: exit=7\nreboot: Power down\n"
            ),
            Some(7)
        );
        assert_eq!(
            parse_guest_exit_code("[app] alembic-guest-shim: exit=0\n"),
            None
        );

        // Reject option-delimiter injection in paths and quote injection in command_override.
        let mut comma_cfg = sample_config();
        comma_cfg.runtime_dir = PathBuf::from("/tmp/bad,net=tap0");
        assert!(comma_cfg.validate().is_err());

        let mut quote_cfg = sample_config();
        quote_cfg.command_override = vec!["/bin/sh".into(), "-c".into(), "echo \"pwn\"".into()];
        assert!(quote_cfg.validate().is_ok());

        let mut nul_cfg = sample_config();
        nul_cfg.command_override = vec!["/bin/sh".into(), "bad\0arg".into()];
        assert!(nul_cfg.validate().is_err());

        let mut oversized_cmdline = sample_config();
        oversized_cmdline.command_override = vec!["x".repeat(MAX_CMDLINE_BYTES / 2 + 64)];
        assert!(oversized_cmdline.validate().is_err());

        let mut bad_limits = sample_config();
        bad_limits.limits = Some(ResourceLimits {
            cpu_quota_pct: Some(0),
            memory_max_mib: Some(256),
            pids_max: Some(64),
            strict: false,
        });
        assert!(bad_limits.validate().is_err());

        // Host vsock ports must be distinct and share the same CID.
        let mut dup_port = sample_config();
        dup_port.planner_vsock = Some(HostVsockBridge {
            cid: 3,
            host_vsock_port: DEFAULT_PLANNER_VSOCK_PORT,
        });
        dup_port.pty_vsock = Some(HostVsockBridge {
            cid: 3,
            host_vsock_port: DEFAULT_PLANNER_VSOCK_PORT,
        });
        assert!(dup_port.validate().is_err());

        let mut mismatch_cid = sample_config();
        mismatch_cid.planner_vsock = Some(HostVsockBridge {
            cid: 4,
            host_vsock_port: DEFAULT_PLANNER_VSOCK_PORT,
        });
        assert!(mismatch_cid.validate().is_err());

        let mut valid_agent = sample_config();
        valid_agent.vsock = None;
        valid_agent.planner_vsock = Some(HostVsockBridge {
            cid: 7,
            host_vsock_port: DEFAULT_PLANNER_VSOCK_PORT,
        });
        valid_agent.pty_vsock = Some(HostVsockBridge {
            cid: 7,
            host_vsock_port: DEFAULT_PTY_VSOCK_PORT,
        });
        valid_agent.egress_vsock = Some(EgressVsockBridge {
            cid: 7,
            host_vsock_port: DEFAULT_EGRESS_VSOCK_PORT,
            guest_local_port: DEFAULT_EGRESS_GUEST_LOCAL_PORT,
        });
        assert!(valid_agent.validate().is_ok());
        let layout = RuntimeLayout::from_config(&valid_agent);
        assert_eq!(
            layout.planner_host_socket,
            Some(PathBuf::from(format!(
                "/tmp/alembic-box-test/vsock.sock_{DEFAULT_PLANNER_VSOCK_PORT}"
            )))
        );
        assert_eq!(
            layout.pty_host_socket,
            Some(PathBuf::from(format!(
                "/tmp/alembic-box-test/vsock.sock_{DEFAULT_PTY_VSOCK_PORT}"
            )))
        );
        let cmdline = build_cmdline(&valid_agent);
        assert!(cmdline.contains(&format!(
            "{CMDLINE_PLANNER_VSOCK_PORT}{DEFAULT_PLANNER_VSOCK_PORT}"
        )));
        assert!(cmdline.contains(&format!("{CMDLINE_PTY_VSOCK_PORT}{DEFAULT_PTY_VSOCK_PORT}")));
    }

    #[test]
    fn wait_for_virtiofsd_sockets_cleans_up_parallel_children_on_early_exit() {
        let cfg = sample_config();
        let layout = RuntimeLayout::from_config(&cfg);
        let sleeper = Command::new("sleep").arg("30").spawn().unwrap();
        let sleeper_pid = sleeper.id();
        let failing = Command::new("false").spawn().unwrap();
        let err = {
            let mut guard = SpawnGuard::new(&layout);
            guard.children.push(sleeper);
            guard.children.push(failing);
            let sockets = vec![
                (
                    PathBuf::from("/tmp/none-1"),
                    PathBuf::from("/tmp/alembic-never-exists-1.sock"),
                ),
                (
                    PathBuf::from("/tmp/none-2"),
                    PathBuf::from("/tmp/alembic-never-exists-2.sock"),
                ),
            ];
            wait_for_virtiofsd_sockets(&mut guard.children, &sockets, Duration::from_secs(2))
        };
        assert!(matches!(err, Err(VmmError::ProcessExitedEarly(_))));
        // Dropping SpawnGuard must have killed and reaped the sibling sleeper.
        assert!(
            !PathBuf::from(format!("/proc/{sleeper_pid}/stat")).exists(),
            "parallel child {sleeper_pid} leaked after SpawnGuard drop"
        );
    }
}
