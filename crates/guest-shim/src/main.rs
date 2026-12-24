//! PureOS minimal PID 1 guest shim for Linux FFI microVMs.

mod config;
mod sys;

use std::fs;
use std::io::{self, Write};
use std::net::{Shutdown, TcpStream};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use config::{resolve_command, ShimConfig};

const MODULES_DIR: &str = "/modules";
const NEWROOT_DIR: &str = "/newroot";
const STATE_MOUNT: &str = "/var/lib/app";
const ARGV_PATH: &str = "/etc/pureos/argv";

fn main() {
    let exit_code = match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("pureos-guest-shim: fatal: {err}");
            1
        }
    };
    println!("pureos-guest-shim: exit={exit_code}");
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();

    if sys::is_pid_one() {
        sys::sync_and_poweroff();
    } else {
        std::process::exit(exit_code);
    }
}

fn run() -> Result<i32, String> {
    mount_pseudo_filesystems()?;

    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let cfg = ShimConfig::parse_cmdline(&cmdline);

    if Path::new(MODULES_DIR).is_dir() {
        bootstrap_from_initramfs(cfg.root_tag.as_deref().unwrap_or("rootfs"))?;
    }

    // RAM-only ephemeral scratch (discarded on exit per ADR-0001).
    let _ = fs::create_dir_all("/tmp");
    sys::mount_fs("tmpfs", "/tmp", "tmpfs", 0, true).map_err(|e| format!("mount /tmp: {e}"))?;

    if !cfg.no_state {
        let _ = fs::create_dir_all(STATE_MOUNT);
        let flags = if cfg.state_ro { sys::MS_RDONLY } else { 0 };
        sys::mount_fs("state", STATE_MOUNT, "virtiofs", flags, false)
            .map_err(|e| format!("mount state virtiofs at {STATE_MOUNT}: {e}"))?;
    }

    sys::bring_up_loopback().map_err(|e| format!("bring up loopback: {e}"))?;

    if let Some((vsock_port, app_port)) = cfg.vsock_bridge() {
        start_vsock_bridge(vsock_port, app_port)?;
    }

    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    let argv_contents = fs::read_to_string(ARGV_PATH).ok();
    let argv = resolve_command(&cli_args, argv_contents.as_deref())?;

    let status = Command::new(&argv[0])
        .args(&argv[1..])
        .env("PATH", "/bin:/usr/bin")
        .env("HOME", "/tmp")
        .status()
        .map_err(|e| format!("spawn {}: {e}", argv[0]))?;

    Ok(status.code().unwrap_or(1))
}

fn mount_pseudo_filesystems() -> Result<(), String> {
    for (src, tgt, fstype) in [
        ("proc", "/proc", "proc"),
        ("sysfs", "/sys", "sysfs"),
        ("devtmpfs", "/dev", "devtmpfs"),
    ] {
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

    thread::spawn(move || loop {
        let Ok(vsock) = listener.accept() else {
            continue;
        };
        thread::spawn(move || {
            let _ = proxy_vsock_to_tcp(vsock, app_port);
        });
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
