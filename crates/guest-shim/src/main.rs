//! Alembic minimal PID 1 guest shim for Linux FFI microVMs.

mod config;
mod sys;

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use config::{
    GuestOciMeta, MAX_OCI_META_BYTES, ShimConfig, parse_and_validate_oci_meta, prepare_oci_launch,
    resolve_command_with_meta, resolve_executable,
};

const MODULES_DIR: &str = "/modules";
const NEWROOT_DIR: &str = "/newroot";
const STATE_MOUNT: &str = "/var/lib/app";
const SECRETS_MOUNT: &str = "/run/alembic/secrets";
const ARGV_PATH: &str = "/etc/alembic/argv";
const OCI_META_PATH: &str = "/etc/alembic/oci-meta.json";

#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o400000;

fn main() {
    let exit_code = match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("alembic-guest-shim: fatal: {err}");
            1
        }
    };
    sys::kill_all_others();
    println!("alembic-guest-shim: exit={exit_code}");
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();

    if sys::is_pid_one() {
        sys::sync_and_poweroff();
    } else {
        std::process::exit(exit_code);
    }
}

fn run() -> Result<i32, String> {
    if sys::is_pid_one() {
        sys::harden_pid_one().map_err(|e| format!("harden PID 1: {e}"))?;
    }
    mount_pseudo_filesystems()?;

    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let cfg = ShimConfig::parse_cmdline(&cmdline);

    if Path::new(MODULES_DIR).is_dir() {
        bootstrap_from_initramfs(cfg.root_tag.as_deref().unwrap_or("rootfs"))?;
    }

    // RAM-only ephemeral scratch (discarded on exit), world-writable with sticky bit
    // so the unprivileged UID 65534 app can write to `/tmp` (`HOME=/tmp`).
    let _ = fs::create_dir_all("/tmp");
    sys::mount_fs_opts("tmpfs", "/tmp", "tmpfs", 0, Some("mode=1777"), true)
        .map_err(|e| format!("mount /tmp: {e}"))?;

    if !cfg.no_state {
        let _ = fs::create_dir_all(STATE_MOUNT);
        let flags = if cfg.state_ro { sys::MS_RDONLY } else { 0 };
        sys::mount_fs("state", STATE_MOUNT, "virtiofs", flags, false)
            .map_err(|e| format!("mount state virtiofs at {STATE_MOUNT}: {e}"))?;
    }

    if cfg.has_secrets {
        let _ = fs::create_dir_all(SECRETS_MOUNT);
        sys::mount_fs("secrets", SECRETS_MOUNT, "virtiofs", sys::MS_RDONLY, false)
            .map_err(|e| format!("mount secrets virtiofs at {SECRETS_MOUNT}: {e}"))?;
    }

    sys::bring_up_loopback().map_err(|e| format!("bring up loopback: {e}"))?;

    if let Some((vsock_port, app_port)) = cfg.vsock_bridge() {
        start_vsock_bridge(vsock_port, app_port)?;
    }
    if let Some((host_vsock_port, local_port)) = cfg.egress_bridge() {
        start_egress_bridge(host_vsock_port, local_port)?;
    }

    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    let oci_meta = load_oci_meta(Path::new(OCI_META_PATH))?;
    let argv_contents = fs::read_to_string(ARGV_PATH).ok();
    let argv = resolve_command_with_meta(&cli_args, oci_meta.as_ref(), argv_contents.as_deref())?;

    let proxy_url = cfg
        .egress_bridge()
        .map(|(_, local_port)| format!("http://127.0.0.1:{local_port}"));
    let launch = prepare_oci_launch(oci_meta.as_ref(), proxy_url.as_deref())?;

    if sys::is_pid_one() {
        // Unlink serial/console device nodes before launching the untrusted app.
        // PID 1 already owns open stdout/stderr fds, and the child loses CAP_MKNOD/CAP_SYS_ADMIN.
        for dev in ["/dev/ttyS0", "/dev/console", "/dev/tty0", "/dev/tty"] {
            let _ = fs::remove_file(dev);
        }
    }

    let program = resolve_executable(&argv[0], &launch.path_env);
    let mut cmd = Command::new(&program);
    cmd.args(&argv[1..])
        .env_clear()
        .envs(&launch.env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(wd) = &launch.working_dir {
        let meta =
            fs::symlink_metadata(wd).map_err(|e| format!("stat OCI working_dir {wd}: {e}"))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "OCI working_dir {wd:?} must be a real directory (symlink rejected)"
            ));
        }
        cmd.current_dir(wd);
    }
    if sys::is_pid_one() {
        // SAFETY: `drop_untrusted_app_privileges` invokes only async-signal-safe Linux syscalls
        // (`prctl`, `setgroups`, `setgid`, `setuid`) with scalar/null arguments.
        unsafe {
            cmd.pre_exec(sys::drop_untrusted_app_privileges);
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", program.display()))?;

    // Prefix every untrusted app output line so it cannot spoof `alembic-guest-shim: exit=...`.
    let out_handle = child
        .stdout
        .take()
        .map(|s| thread::spawn(move || forward_prefixed(s, "[app] ")));
    let err_handle = child
        .stderr
        .take()
        .map(|s| thread::spawn(move || forward_prefixed(s, "[app-err] ")));

    let status = child.wait().map_err(|e| format!("wait {}: {e}", argv[0]))?;
    if let Some(h) = out_handle {
        let _ = h.join();
    }
    if let Some(h) = err_handle {
        let _ = h.join();
    }

    Ok(status.code().unwrap_or(1))
}

fn load_oci_meta(path: &Path) -> Result<Option<GuestOciMeta>, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("open {}: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} must be a regular file", path.display()));
    }
    if meta.len() > MAX_OCI_META_BYTES {
        return Err(format!(
            "{} exceeds {MAX_OCI_META_BYTES} byte limit",
            path.display()
        ));
    }
    let mut raw = Vec::new();
    file.take(MAX_OCI_META_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    parse_and_validate_oci_meta(&raw).map(Some)
}

fn forward_prefixed<R: Read>(reader: R, prefix: &str) {
    let mut br = BufReader::new(reader);
    let mut raw = Vec::new();
    while let Ok(n) = br.read_until(b'\n', &mut raw) {
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&raw);
        let mut out = io::stdout().lock();
        let _ = write!(out, "{prefix}{line}");
        if !line.ends_with('\n') {
            let _ = writeln!(out);
        }
        raw.clear();
    }
}

fn mount_pseudo_filesystems() -> Result<(), String> {
    let _ = fs::create_dir_all("/proc");
    if sys::mount_fs_opts("proc", "/proc", "proc", 0, Some("hidepid=2"), true).is_err() {
        sys::mount_fs("proc", "/proc", "proc", 0, true).map_err(|e| format!("mount /proc: {e}"))?;
    }
    for (src, tgt, fstype) in [("sysfs", "/sys", "sysfs"), ("devtmpfs", "/dev", "devtmpfs")] {
        let _ = fs::create_dir_all(tgt);
        sys::mount_fs(src, tgt, fstype, 0, true).map_err(|e| format!("mount {tgt}: {e}"))?;
    }
    Ok(())
}

/// Load unmodified nixpkgs virtiofs/vsock modules, mount RO FFI rootfs, and chroot into it.
fn bootstrap_from_initramfs(root_tag: &str) -> Result<(), String> {
    let mut mods: Vec<_> = fs::read_dir(MODULES_DIR)
        .map_err(|e| format!("read {MODULES_DIR}: {e}"))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("ko"))
        .collect();
    mods.sort();

    for path in mods {
        sys::load_module(&path).map_err(|e| format!("load {}: {e}", path.display()))?;
    }

    fs::create_dir_all(NEWROOT_DIR).map_err(|e| format!("mkdir {NEWROOT_DIR}: {e}"))?;
    sys::mount_fs(root_tag, NEWROOT_DIR, "virtiofs", sys::MS_RDONLY, false)
        .map_err(|e| format!("mount rootfs tag '{root_tag}': {e}"))?;

    for sub in ["proc", "sys", "dev"] {
        let src = format!("/{sub}");
        let dst = format!("{NEWROOT_DIR}/{sub}");
        sys::mount_move(&src, &dst).map_err(|e| format!("move {src} -> {dst}: {e}"))?;
    }

    sys::chroot_into(NEWROOT_DIR).map_err(|e| format!("chroot {NEWROOT_DIR}: {e}"))
}

/// Bridge guest `AF_VSOCK:<vsock_port>` connections to `127.0.0.1:<app_port>` with zero NICs.
fn start_vsock_bridge(vsock_port: u32, app_port: u16) -> Result<(), String> {
    let listener = sys::VsockListener::bind(vsock_port)
        .map_err(|e| format!("bind AF_VSOCK port {vsock_port}: {e}"))?;

    thread::spawn(move || {
        loop {
            let Ok(vsock) = listener.accept() else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            thread::spawn(move || {
                let _ = proxy_vsock_to_tcp(vsock, app_port);
            });
        }
    });
    Ok(())
}

/// Bridge guest `127.0.0.1:<local_port>` connections outbound to host L7 proxy over `AF_VSOCK` CID=2.
fn start_egress_bridge(host_vsock_port: u32, local_port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", local_port))
        .map_err(|e| format!("bind 127.0.0.1:{local_port} for egress bridge: {e}"))?;

    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut tcp_rx) = conn else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            thread::spawn(move || {
                let mut vsock_tx = match sys::VsockStream::connect_host(host_vsock_port) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!(
                            "alembic-guest-shim: egress vsock connect({host_vsock_port}) failed: {e}"
                        );
                        return;
                    }
                };
                let (Ok(mut tcp_tx), Ok(mut vsock_rx)) = (tcp_rx.try_clone(), vsock_tx.try_clone())
                else {
                    return;
                };
                let t = thread::spawn(move || {
                    let _ = io::copy(&mut tcp_rx, &mut vsock_tx);
                    vsock_tx.shutdown_write();
                });
                let _ = io::copy(&mut vsock_rx, &mut tcp_tx);
                let _ = tcp_tx.shutdown(Shutdown::Write);
                let _ = t.join();
            });
        }
    });
    Ok(())
}

fn proxy_vsock_to_tcp(mut vsock_rx: sys::VsockStream, app_port: u16) -> io::Result<()> {
    let mut tcp_tx = connect_loopback_with_retry(app_port)?;
    let mut tcp_rx = tcp_tx.try_clone()?;
    let mut vsock_tx = vsock_rx.try_clone()?;

    let t = thread::spawn(move || {
        let _ = io::copy(&mut vsock_rx, &mut tcp_tx);
        let _ = tcp_tx.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut tcp_rx, &mut vsock_tx);
    vsock_tx.shutdown_write();
    let _ = t.join();
    Ok(())
}

fn connect_loopback_with_retry(app_port: u16) -> io::Result<TcpStream> {
    let mut last_err = None;
    for _ in 0..40 {
        match TcpStream::connect(("127.0.0.1", app_port)) {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("loopback connect failed")))
}
