//! Narrow Supervisor VMM launcher (ADR-0003): `boot_box`, `run_ephemeral`, `stop_box`.
//!
//! Enforces ADR-0002's zero-NIC invariant (zero `--net` flags; all host↔guest I/O over `vsock`)
//! and mounts immutable FFI artifacts strictly read-only via `virtiofsd`.

#![forbid(unsafe_code)]

pub mod vsock;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const SOCKET_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const SHIM_EXIT_MARKER: &str = "pureos-guest-shim: exit=";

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
    /// Guest `AF_VSOCK` port bound by `pureos-guest-shim`.
    pub guest_port: u32,
    /// Guest `127.0.0.1:<app_port>` TCP port of the wrapped Linux FFI app.
    pub app_port: u16,
}

#[derive(Debug, Clone)]
pub struct BoxConfig {
    pub kernel: PathBuf,
    pub initramfs: Option<PathBuf>,
    pub rootfs_dir: PathBuf,
    pub state: Option<StateMount>,
    pub vsock: Option<VsockBridge>,
    pub memory_mib: u32,
    pub cpus: u32,
    pub runtime_dir: PathBuf,
    pub command_override: Vec<String>,
    pub cloud_hypervisor_bin: PathBuf,
    pub virtiofsd_bin: PathBuf,
}

impl BoxConfig {
    pub fn validate(&self) -> Result<(), VmmError> {
        if self.memory_mib < 64 {
            return Err(VmmError::InvalidConfig("memory_mib must be >= 64".into()));
        }
        if self.cpus == 0 {
            return Err(VmmError::InvalidConfig("cpus must be >= 1".into()));
        }
        if let Some(vs) = &self.vsock {
            if vs.cid < 3 {
                return Err(VmmError::InvalidConfig(
                    "vsock cid must be >= 3 (0..=2 are reserved)".into(),
                ));
            }
            if vs.guest_port == 0 || vs.app_port == 0 {
                return Err(VmmError::InvalidConfig(
                    "vsock guest_port and app_port must be > 0".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeLayout {
    pub rootfs_socket: PathBuf,
    pub state_socket: Option<PathBuf>,
    pub vsock_socket: Option<PathBuf>,
    pub serial_log: PathBuf,
}

impl RuntimeLayout {
    pub fn from_config(cfg: &BoxConfig) -> Self {
        Self {
            rootfs_socket: cfg.runtime_dir.join("rootfs.sock"),
            state_socket: cfg
                .state
                .as_ref()
                .map(|_| cfg.runtime_dir.join("state.sock")),
            vsock_socket: cfg
                .vsock
                .as_ref()
                .map(|_| cfg.runtime_dir.join("vsock.sock")),
            serial_log: cfg.runtime_dir.join("serial.log"),
        }
    }
}

/// Build `virtiofsd` CLI arguments for a single shared directory.
pub fn build_virtiofsd_args(shared_dir: &Path, socket_path: &Path, read_only: bool) -> Vec<String> {
    let mut args = vec![
        "--socket-path".into(),
        socket_path.display().to_string(),
        "--shared-dir".into(),
        shared_dir.display().to_string(),
        "--sandbox=namespace".into(),
        "--inode-file-handles=never".into(),
    ];
    if read_only {
        args.push("--readonly".into());
    }
    args
}

/// Build the Linux kernel command line for `pureos-guest-shim`.
pub fn build_cmdline(cfg: &BoxConfig) -> String {
    let mut parts: Vec<String> = vec!["console=ttyS0".into(), "loglevel=3".into()];

    if cfg.initramfs.is_some() {
        parts.push("rdinit=/init".into());
        parts.push("pureos.root_tag=rootfs".into());
    } else {
        parts.push("root=rootfs".into());
        parts.push("rootfstype=virtiofs".into());
        parts.push("ro".into());
        parts.push("init=/init".into());
    }

    match &cfg.state {
        Some(st) => parts.push(format!("pureos.state_ro={}", u8::from(st.read_only))),
        None => parts.push("pureos.no_state=1".into()),
    }

    if let Some(vs) = &cfg.vsock {
        parts.push(format!("pureos.vsock_port={}", vs.guest_port));
        parts.push(format!("pureos.app_port={}", vs.app_port));
    }

    if !cfg.command_override.is_empty() {
        parts.push("--".into());
        for arg in &cfg.command_override {
            parts.push(quote_cmdline_arg(arg));
        }
    }

    parts.join(" ")
}

fn quote_cmdline_arg(arg: &str) -> String {
    if arg.is_empty() || arg.chars().any(char::is_whitespace) {
        let escaped = arg.replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        arg.to_string()
    }
}

/// Enforce ADR-0002's zero-NIC invariant on any Cloud Hypervisor argument vector.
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
        "tag=rootfs,socket={}",
        layout.rootfs_socket.display()
    ));
    if let Some(state_sock) = &layout.state_socket {
        args.push(format!("tag=state,socket={}", state_sock.display()));
    }

    if let (Some(vs), Some(vsock_sock)) = (&cfg.vsock, &layout.vsock_socket) {
        args.push("--vsock".into());
        args.push(format!("cid={},socket={}", vs.cid, vsock_sock.display()));
    }

    assert_zero_nic(&args)?;
    Ok(args)
}

/// Parse `pureos-guest-shim: exit=<N>` from captured guest serial output.
pub fn parse_guest_exit_code(serial_log: &str) -> Option<i32> {
    serial_log.lines().rev().find_map(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix(SHIM_EXIT_MARKER)
            .and_then(|rest| rest.trim().parse::<i32>().ok())
    })
}

/// Handle to a running microVM and its supporting `virtiofsd` daemons.
/// Dropping cleans up all child processes so no leaked daemons survive errors.
pub struct RunningBox {
    ch_child: Child,
    virtiofsd_children: Vec<Child>,
    layout: RuntimeLayout,
}

impl RunningBox {
    pub fn layout(&self) -> &RuntimeLayout {
        &self.layout
    }

    pub fn try_wait_vmm(&mut self) -> Result<Option<std::process::ExitStatus>, VmmError> {
        self.ch_child
            .try_wait()
            .map_err(|e| VmmError::Io(format!("poll cloud-hypervisor: {e}")))
    }

    fn shutdown_children(&mut self) {
        if let Ok(None) = self.ch_child.try_wait() {
            let _ = self.ch_child.kill();
            let _ = self.ch_child.wait();
        }
        // Give virtiofsd a brief moment to exit cleanly after vhost-user disconnect.
        let deadline = Instant::now() + Duration::from_millis(500);
        for child in &mut self.virtiofsd_children {
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(20));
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
        if let Some(s) = &self.layout.vsock_socket {
            let _ = fs::remove_file(s);
        }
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

/// Boot an isolated FFI microVM (`virtiofsd` shares + zero-NIC `cloud-hypervisor`).
pub fn boot_box(cfg: &BoxConfig) -> Result<RunningBox, VmmError> {
    cfg.validate()?;
    fs::create_dir_all(&cfg.runtime_dir).map_err(|e| {
        VmmError::Io(format!(
            "create runtime dir {}: {e}",
            cfg.runtime_dir.display()
        ))
    })?;

    let layout = RuntimeLayout::from_config(cfg);
    cleanup_stale_sockets(&layout);

    let mut virtiofsd_children = Vec::new();
    // Rootfs FFI artifact is unconditionally read-only (ADR-0001 §3).
    let rootfs_daemon = spawn_virtiofsd(
        &cfg.virtiofsd_bin,
        &cfg.rootfs_dir,
        &layout.rootfs_socket,
        true,
    )?;
    virtiofsd_children.push(rootfs_daemon);

    if let (Some(st), Some(state_sock)) = (&cfg.state, &layout.state_socket) {
        let state_daemon =
            spawn_virtiofsd(&cfg.virtiofsd_bin, &st.host_dir, state_sock, st.read_only)?;
        virtiofsd_children.push(state_daemon);
    }

    let ch_args = build_ch_args(cfg, &layout)?;
    let ch_child = Command::new(&cfg.cloud_hypervisor_bin)
        .args(&ch_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| {
            kill_children(&mut virtiofsd_children);
            VmmError::Io(format!("spawn {}: {e}", cfg.cloud_hypervisor_bin.display()))
        })?;

    Ok(RunningBox {
        ch_child,
        virtiofsd_children,
        layout,
    })
}

/// Stop a running microVM and clean up its `virtiofsd` daemons and sockets.
pub fn stop_box(mut running: RunningBox) -> Result<(), VmmError> {
    running.shutdown_children();
    Ok(())
}

/// Boot an ephemeral workspace microVM, wait for clean guest poweroff, and return output.
pub fn run_ephemeral(cfg: &BoxConfig, timeout: Duration) -> Result<EphemeralResult, VmmError> {
    let mut running = boot_box(cfg)?;
    let deadline = Instant::now() + timeout;

    let vmm_status = loop {
        if let Some(status) = running.try_wait_vmm()? {
            break status;
        }
        if Instant::now() >= deadline {
            stop_box(running)?;
            return Err(VmmError::Timeout(timeout));
        }
        thread::sleep(Duration::from_millis(25));
    };

    let serial_log = fs::read_to_string(&running.layout.serial_log).unwrap_or_default();
    stop_box(running)?;

    let exit_code = if !vmm_status.success() {
        vmm_status.code().unwrap_or(1)
    } else {
        parse_guest_exit_code(&serial_log).unwrap_or(0)
    };

    Ok(EphemeralResult {
        exit_code,
        serial_log,
    })
}

fn cleanup_stale_sockets(layout: &RuntimeLayout) {
    let _ = fs::remove_file(&layout.rootfs_socket);
    if let Some(s) = &layout.state_socket {
        let _ = fs::remove_file(s);
    }
    if let Some(s) = &layout.vsock_socket {
        let _ = fs::remove_file(s);
    }
    let _ = fs::remove_file(&layout.serial_log);
}

fn spawn_virtiofsd(
    bin: &Path,
    shared_dir: &Path,
    socket_path: &Path,
    read_only: bool,
) -> Result<Child, VmmError> {
    let args = build_virtiofsd_args(shared_dir, socket_path, read_only);
    let mut child = Command::new(bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| VmmError::Io(format!("spawn {}: {e}", bin.display())))?;

    let deadline = Instant::now() + SOCKET_WAIT_TIMEOUT;
    while !socket_path.exists() {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| VmmError::Io(format!("poll virtiofsd: {e}")))?
        {
            return Err(VmmError::ProcessExitedEarly(format!(
                "virtiofsd for {} exited with {status}",
                shared_dir.display()
            )));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(VmmError::Timeout(SOCKET_WAIT_TIMEOUT));
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(child)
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
                host_dir: PathBuf::from("/var/lib/pureos/notes"),
                read_only: true,
            }),
            vsock: Some(VsockBridge {
                cid: 3,
                guest_port: 8080,
                app_port: 8080,
            }),
            memory_mib: 256,
            cpus: 1,
            runtime_dir: PathBuf::from("/tmp/pureos-box-test"),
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

        assert!(args
            .iter()
            .all(|a| a != "--net" && !a.starts_with("--net=")));
        assert!(args.contains(&"size=256M,shared=on".to_string()));
        assert!(args.contains(&"tag=rootfs,socket=/tmp/pureos-box-test/rootfs.sock".to_string()));
        assert!(args.contains(&"tag=state,socket=/tmp/pureos-box-test/state.sock".to_string()));
        assert!(args.contains(&"cid=3,socket=/tmp/pureos-box-test/vsock.sock".to_string()));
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
        assert!(cmdline.contains("pureos.root_tag=rootfs"));
        assert!(cmdline.contains("pureos.state_ro=1"));
        assert!(cmdline.contains("pureos.vsock_port=8080"));
        assert!(cmdline.contains("pureos.app_port=8080"));

        let mut direct = sample_config();
        direct.initramfs = None;
        direct.vsock = None;
        direct.state = Some(StateMount {
            host_dir: PathBuf::from("/tmp/branch"),
            read_only: false,
        });
        direct.command_override = vec![
            "/bin/busybox".into(),
            "sh".into(),
            "-c".into(),
            "echo hi > /var/lib/app/out.txt".into(),
        ];
        let direct_cmdline = build_cmdline(&direct);
        assert!(direct_cmdline.contains("root=rootfs rootfstype=virtiofs ro init=/init"));
        assert!(direct_cmdline.contains("pureos.state_ro=0"));
        assert!(
            direct_cmdline.ends_with("-- /bin/busybox sh -c \"echo hi > /var/lib/app/out.txt\"")
        );
    }

    #[test]
    fn builds_virtiofsd_ro_and_rw_args() {
        let ro = build_virtiofsd_args(Path::new("/ro"), Path::new("/s.sock"), true);
        assert!(ro.contains(&"--readonly".to_string()));
        assert!(ro.contains(&"--sandbox=namespace".to_string()));

        let rw = build_virtiofsd_args(Path::new("/rw"), Path::new("/s.sock"), false);
        assert!(!rw.contains(&"--readonly".to_string()));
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

        let log = "[0.1] booting\nhello world\npureos-guest-shim: exit=42\n[0.3] ACPI power off\n";
        assert_eq!(parse_guest_exit_code(log), Some(42));
        assert_eq!(parse_guest_exit_code("no marker here"), None);
    }
}
