//! Alembic minimal PID 1 guest shim for Linux FFI microVMs.

#![deny(unsafe_code)]

mod config;
#[allow(unsafe_code)]
mod sys;

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use config::{
    GUEST_PLANNER_SOCK_PATH, GuestOciMeta, MAX_OCI_META_BYTES, ShimConfig,
    parse_and_validate_oci_meta, prepare_oci_launch, resolve_command_with_meta, resolve_executable,
};

const MODULES_DIR: &str = "/modules";
const NEWROOT_DIR: &str = "/newroot";
const STATE_MOUNT: &str = "/var/lib/app";
const SECRETS_MOUNT: &str = "/run/alembic/secrets";
const ARGV_PATH: &str = "/etc/alembic/argv";
const OCI_META_PATH: &str = "/etc/alembic/oci-meta.json";
const MAX_LOG_LINE_BYTES: usize = 16 * 1024;
const PTY_FRAME_DATA: u8 = 0x01;
const PTY_FRAME_RESIZE: u8 = 0x02;
const PTY_FRAME_MAX_PAYLOAD: usize = 64 * 1024;
const EIO: i32 = 5;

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
    if let Some(planner_port) = cfg.planner_vsock_port {
        start_planner_bridge(planner_port)?;
    }
    if cfg.pty_vsock_port.is_some() {
        let _ = fs::create_dir_all("/dev/pts");
        sys::mount_fs_opts(
            "devpts",
            "/dev/pts",
            "devpts",
            0,
            Some("newinstance,ptmxmode=0666,mode=0620"),
            true,
        )
        .map_err(|e| format!("mount /dev/pts: {e}"))?;
    }

    let cli_args: Vec<String> = if !cfg.arg_override.is_empty() {
        cfg.arg_override.clone()
    } else {
        std::env::args().skip(1).collect()
    };
    let oci_meta = load_oci_meta(Path::new(OCI_META_PATH))?;
    let argv_contents = fs::read_to_string(ARGV_PATH).ok();
    let argv = resolve_command_with_meta(&cli_args, oci_meta.as_ref(), argv_contents.as_deref())?;

    let proxy_url = cfg
        .egress_bridge()
        .map(|(_, local_port)| format!("http://127.0.0.1:{local_port}"));
    let planner_sock = cfg.planner_vsock_port.map(|_| GUEST_PLANNER_SOCK_PATH);
    let launch = prepare_oci_launch(oci_meta.as_ref(), proxy_url.as_deref(), planner_sock)?;

    if sys::is_pid_one() {
        // Unlink serial/console device nodes before launching the untrusted app.
        // PID 1 already owns open stdout/stderr fds, and the child loses CAP_MKNOD/CAP_SYS_ADMIN.
        // In PTY mode keep `/dev/tty` intact so the child can access its isolated controlling PTY.
        let serial_devs: &[&str] = if cfg.pty_vsock_port.is_some() {
            &["/dev/ttyS0", "/dev/console", "/dev/tty0"]
        } else {
            &["/dev/ttyS0", "/dev/console", "/dev/tty0", "/dev/tty"]
        };
        for dev in serial_devs {
            let _ = fs::remove_file(dev);
        }
    }

    let program = resolve_executable(&argv[0], &launch.path_env);
    let mut cmd = Command::new(&program);
    cmd.args(&argv[1..]).env_clear().envs(&launch.env);
    if cfg.pty_vsock_port.is_some() && !launch.env.contains_key("TERM") {
        cmd.env("TERM", "xterm-256color");
    }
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

    if let Some(pty_port) = cfg.pty_vsock_port {
        return run_child_with_pty(cmd, &program, pty_port);
    }

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if sys::is_pid_one() {
        sys::set_untrusted_pre_exec(&mut cmd);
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

fn connect_host_vsock_with_retry(host_port: u32) -> io::Result<sys::VsockStream> {
    let mut last_err = None;
    let mut delay_ms = 5u64;
    for _ in 0..80 {
        match sys::VsockStream::connect_host(host_port) {
            Ok(s) => return Ok(s),
            Err(e) => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(delay_ms));
                delay_ms = (delay_ms * 2).min(25);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("host vsock connect failed")))
}

fn run_child_with_pty(mut cmd: Command, program: &Path, pty_port: u32) -> Result<i32, String> {
    let pty = sys::open_guest_pty().map_err(|e| format!("open guest PTY: {e}"))?;
    let mut vsock_tx = connect_host_vsock_with_retry(pty_port)
        .map_err(|e| format!("connect PTY vsock port {pty_port}: {e}"))?;
    let mut vsock_rx = vsock_tx
        .try_clone()
        .map_err(|e| format!("clone PTY vsock stream: {e}"))?;
    let mut master_rx = pty
        .master
        .try_clone()
        .map_err(|e| format!("clone PTY master: {e}"))?;
    let master_tx = pty.master;

    cmd.stdin(pty.slave_in)
        .stdout(pty.slave_out)
        .stderr(pty.slave_err);
    sys::set_untrusted_pty_pre_exec(&mut cmd, sys::is_pid_one());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {} on PTY: {e}", program.display()))?;
    // Release parent-held PTY slave fds immediately so master read receives EIO on child exit.
    drop(cmd);

    // Slave fds moved into `Command` and are closed in the parent after `spawn()`.
    let out_handle = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match master_rx.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if vsock_tx.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                // Linux returns EIO on PTY master read once all slave fds close.
                Err(e) if e.raw_os_error() == Some(EIO) => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        vsock_tx.shutdown_write();
    });

    thread::spawn(move || {
        let mut master_w = &master_tx;
        relay_pty_input_frames(
            &mut vsock_rx,
            |data| master_w.write_all(data),
            |rows, cols| {
                let _ = sys::set_pty_winsize(&master_tx, rows, cols);
            },
        );
    });

    let status = child
        .wait()
        .map_err(|e| format!("wait {}: {e}", program.display()))?;
    let _ = out_handle.join();
    Ok(status.code().unwrap_or(1))
}

/// Bind `/tmp/alembic-planner.sock` for UID 65534 and relay each connection to host `AF_VSOCK`.
fn start_planner_bridge(host_vsock_port: u32) -> Result<(), String> {
    let sock_path = Path::new(GUEST_PLANNER_SOCK_PATH);
    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("bind planner socket {}: {e}", sock_path.display()))?;
    if sys::is_pid_one() {
        sys::chown_untrusted(sock_path)
            .map_err(|e| format!("chown planner socket {}: {e}", sock_path.display()))?;
    }
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod planner socket {}: {e}", sock_path.display()))?;

    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut unix_rx) = conn else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            thread::spawn(move || {
                let mut vsock_tx = match sys::VsockStream::connect_host(host_vsock_port) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!(
                            "alembic-guest-shim: planner vsock connect({host_vsock_port}) failed: {e}"
                        );
                        return;
                    }
                };
                let (Ok(mut unix_tx), Ok(mut vsock_rx)) =
                    (unix_rx.try_clone(), vsock_tx.try_clone())
                else {
                    return;
                };
                let t = thread::spawn(move || {
                    let _ = io::copy(&mut unix_rx, &mut vsock_tx);
                    vsock_tx.shutdown_write();
                });
                let _ = io::copy(&mut vsock_rx, &mut unix_tx);
                let _ = unix_tx.shutdown(Shutdown::Write);
                let _ = t.join();
            });
        }
    });
    Ok(())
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
    let mut out = io::stdout().lock();
    forward_prefixed_to(reader, prefix, &mut out);
}

fn forward_prefixed_to<R: Read, W: Write>(mut reader: R, prefix: &str, out: &mut W) {
    let mut line = Vec::with_capacity(256);
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => {
                if !line.is_empty() {
                    let s = String::from_utf8_lossy(&line);
                    let _ = writeln!(out, "{prefix}{s}");
                }
                break;
            }
            Ok(n) => {
                for &byte in &buf[..n] {
                    line.push(byte);
                    if byte == b'\n' || line.len() >= MAX_LOG_LINE_BYTES {
                        let s = String::from_utf8_lossy(&line);
                        let _ = write!(out, "{prefix}{s}");
                        if byte != b'\n' {
                            let _ = writeln!(out);
                        }
                        line.clear();
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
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

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut off = 0;
    while off < buf.len() {
        match r.read(&mut buf[off..]) {
            Ok(0) => return Ok(false),
            Ok(n) => off += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// Decode framed host->guest PTY packets (`[tag: u8][len: u32 BE][payload]`).
fn relay_pty_input_frames<R: Read>(
    reader: &mut R,
    mut on_data: impl FnMut(&[u8]) -> io::Result<()>,
    mut on_resize: impl FnMut(u16, u16),
) {
    let mut hdr = [0u8; 5];
    let mut buf = [0u8; 4096];
    while let Ok(true) = read_exact_or_eof(reader, &mut hdr) {
        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len > PTY_FRAME_MAX_PAYLOAD {
            break;
        }
        match tag {
            PTY_FRAME_DATA => {
                let mut rem = len;
                let mut failed = false;
                while rem > 0 {
                    let want = rem.min(buf.len());
                    match read_exact_or_eof(reader, &mut buf[..want]) {
                        Ok(true) => {
                            if on_data(&buf[..want]).is_err() {
                                failed = true;
                                break;
                            }
                            rem -= want;
                        }
                        Ok(false) | Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                if failed {
                    break;
                }
            }
            PTY_FRAME_RESIZE => {
                if len != 4 {
                    break;
                }
                let mut payload = [0u8; 4];
                if !matches!(read_exact_or_eof(reader, &mut payload), Ok(true)) {
                    break;
                }
                let rows = u16::from_be_bytes([payload[0], payload[1]]);
                let cols = u16::from_be_bytes([payload[2], payload[3]]);
                on_resize(rows, cols);
            }
            _ => break,
        }
    }
}

fn connect_loopback_with_retry(app_port: u16) -> io::Result<TcpStream> {
    let mut last_err = None;
    let mut delay_ms = 5u64;
    for _ in 0..80 {
        match TcpStream::connect(("127.0.0.1", app_port)) {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(delay_ms));
                delay_ms = (delay_ms * 2).min(25);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("loopback connect failed")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_prefixed_chunks_long_line_without_unbounded_alloc() {
        let input = vec![b'A'; MAX_LOG_LINE_BYTES * 4];
        let mut out = Vec::new();
        forward_prefixed_to(io::Cursor::new(&input), "[app] ", &mut out);
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        for l in lines {
            assert!(l.starts_with("[app] "));
            assert_eq!(l.len(), "[app] ".len() + MAX_LOG_LINE_BYTES);
        }
    }

    fn encode_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(tag);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn pty_frame_decoder_handles_data_resize_and_zero_len() {
        let mut wire = Vec::new();
        wire.extend(encode_frame(PTY_FRAME_DATA, b"hello "));
        wire.extend(encode_frame(PTY_FRAME_RESIZE, &[0, 42, 0, 132]));
        wire.extend(encode_frame(PTY_FRAME_DATA, b""));
        wire.extend(encode_frame(PTY_FRAME_DATA, b"world"));

        let mut data = Vec::new();
        let mut resizes = Vec::new();
        relay_pty_input_frames(
            &mut io::Cursor::new(wire),
            |chunk| {
                data.extend_from_slice(chunk);
                Ok(())
            },
            |r, c| resizes.push((r, c)),
        );
        assert_eq!(data, b"hello world");
        assert_eq!(resizes, vec![(42, 132)]);
    }

    #[test]
    fn pty_frame_decoder_stops_on_oversized_or_bad_tag() {
        let mut oversized = vec![PTY_FRAME_DATA];
        oversized.extend_from_slice(&((PTY_FRAME_MAX_PAYLOAD + 1) as u32).to_be_bytes());
        oversized.extend(encode_frame(PTY_FRAME_DATA, b"never"));
        let mut data = Vec::new();
        relay_pty_input_frames(
            &mut io::Cursor::new(oversized),
            |c| {
                data.extend_from_slice(c);
                Ok(())
            },
            |_, _| panic!("unexpected resize"),
        );
        assert!(data.is_empty());

        let mut bad_tag = encode_frame(0x99, b"x");
        bad_tag.extend(encode_frame(PTY_FRAME_DATA, b"never"));
        relay_pty_input_frames(
            &mut io::Cursor::new(bad_tag),
            |c| {
                data.extend_from_slice(c);
                Ok(())
            },
            |_, _| panic!("unexpected resize"),
        );
        assert!(data.is_empty());

        let mut bad_resize = encode_frame(PTY_FRAME_RESIZE, &[0, 10]);
        bad_resize.extend(encode_frame(PTY_FRAME_DATA, b"never"));
        relay_pty_input_frames(
            &mut io::Cursor::new(bad_resize),
            |c| {
                data.extend_from_slice(c);
                Ok(())
            },
            |_, _| panic!("unexpected resize"),
        );
        assert!(data.is_empty());
    }
}
