//! `alembic-vmm` CLI: `run-ephemeral`, `serve`, and `vsock-get`.

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process;
use std::thread;
use std::time::Duration;

use alembic_vmm::vsock::vsock_http_get;
use alembic_vmm::{
    BoxConfig, DEFAULT_BOX_CPUS, DEFAULT_BOX_MEMORY_MIB, ResourceLimits, RunDirGuard, StateMount,
    VmmError, VsockBridge, boot_box, create_private_run_dir, run_ephemeral, stop_box,
};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        process::exit(0);
    }

    let result = match args[0].as_str() {
        "run-ephemeral" => cmd_run_ephemeral(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
        "vsock-get" => cmd_vsock_get(&args[1..]),
        other => Err(VmmError::InvalidConfig(format!(
            "unknown subcommand: {other}"
        ))),
    };

    match result {
        Ok(code) => process::exit(code),
        Err(err) => {
            eprintln!("alembic-vmm: {err}");
            process::exit(1);
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage:
  alembic-vmm run-ephemeral --kernel <bzImage> [--initramfs <cpio>] --rootfs <dir> [--state <dir>] [--state-ro] [--runtime-dir <dir>] [--memory <MiB>] [--timeout <secs>] [-- <cmd...>]
  alembic-vmm serve --kernel <bzImage> [--initramfs <cpio>] --rootfs <dir> --state <dir> [--state-ro] --vsock-cid <cid> --vsock-port <port> --app-port <port> --runtime-dir <dir> [--memory <MiB>]
  alembic-vmm vsock-get --socket <vsock.sock> --port <guest_port> --path <http_path>"
    );
}

fn cmd_run_ephemeral(args: &[String]) -> Result<i32, VmmError> {
    let (cfg, timeout, _run_guard) = parse_box_args(args, false)?;
    let res = run_ephemeral(&cfg, timeout)?;
    print!("{}", res.serial_log);
    Ok(res.exit_code)
}

fn cmd_serve(args: &[String]) -> Result<i32, VmmError> {
    let (cfg, _timeout, _run_guard) = parse_box_args(args, true)?;
    let mut running = boot_box(&cfg)?;
    if let Some(sock) = &running.layout().vsock_socket {
        println!("vsock_socket={}", sock.display());
    }
    println!("serial_log={}", running.layout().serial_log.display());

    loop {
        if let Some(status) = running.try_wait_vmm()? {
            let code = status.code().unwrap_or(0);
            stop_box(running)?;
            return Ok(code);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn cmd_vsock_get(args: &[String]) -> Result<i32, VmmError> {
    let mut socket: Option<PathBuf> = None;
    let mut port: Option<u32> = None;
    let mut path = "/".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                socket = Some(PathBuf::from(next_val(args, &mut i, "--socket")?));
            }
            "--port" => {
                let raw = next_val(args, &mut i, "--port")?;
                port = Some(
                    raw.parse::<u32>()
                        .map_err(|_| VmmError::InvalidConfig(format!("invalid --port: {raw}")))?,
                );
            }
            "--path" => {
                path = next_val(args, &mut i, "--path")?;
            }
            other => {
                return Err(VmmError::InvalidConfig(format!("unexpected flag: {other}")));
            }
        }
        i += 1;
    }

    let sock = socket.ok_or_else(|| VmmError::InvalidConfig("--socket is required".into()))?;
    let port = port.ok_or_else(|| VmmError::InvalidConfig("--port is required".into()))?;
    let response = vsock_http_get(&sock, port, &path)?;
    print!("{response}");
    Ok(0)
}

fn parse_box_args(
    args: &[String],
    require_vsock: bool,
) -> Result<(BoxConfig, Duration, Option<RunDirGuard>), VmmError> {
    let mut kernel: Option<PathBuf> = None;
    let mut initramfs: Option<PathBuf> = None;
    let mut rootfs_dir: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut state_ro = false;
    let mut runtime_dir: Option<PathBuf> = None;
    let mut memory_mib: u32 = DEFAULT_BOX_MEMORY_MIB;
    let mut cpus: u32 = DEFAULT_BOX_CPUS;
    let mut timeout_secs: u64 = 60;
    let mut vsock_cid: Option<u32> = None;
    let mut vsock_port: Option<u32> = None;
    let mut app_port: Option<u16> = None;
    let mut command_override = Vec::new();
    let mut ch_bin = PathBuf::from("cloud-hypervisor");
    let mut vfsd_bin = PathBuf::from("virtiofsd");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                command_override = args[i + 1..].to_vec();
                break;
            }
            "--kernel" => kernel = Some(PathBuf::from(next_val(args, &mut i, "--kernel")?)),
            "--initramfs" => {
                initramfs = Some(PathBuf::from(next_val(args, &mut i, "--initramfs")?));
            }
            "--rootfs" => rootfs_dir = Some(PathBuf::from(next_val(args, &mut i, "--rootfs")?)),
            "--state" => state_dir = Some(PathBuf::from(next_val(args, &mut i, "--state")?)),
            "--state-ro" => state_ro = true,
            "--runtime-dir" => {
                runtime_dir = Some(PathBuf::from(next_val(args, &mut i, "--runtime-dir")?));
            }
            "--memory" => {
                let raw = next_val(args, &mut i, "--memory")?;
                memory_mib = raw
                    .parse()
                    .map_err(|_| VmmError::InvalidConfig(format!("invalid --memory: {raw}")))?;
            }
            "--cpus" => {
                let raw = next_val(args, &mut i, "--cpus")?;
                cpus = raw
                    .parse()
                    .map_err(|_| VmmError::InvalidConfig(format!("invalid --cpus: {raw}")))?;
            }
            "--timeout" => {
                let raw = next_val(args, &mut i, "--timeout")?;
                timeout_secs = raw
                    .parse()
                    .map_err(|_| VmmError::InvalidConfig(format!("invalid --timeout: {raw}")))?;
            }
            "--vsock-cid" => {
                let raw = next_val(args, &mut i, "--vsock-cid")?;
                vsock_cid =
                    Some(raw.parse().map_err(|_| {
                        VmmError::InvalidConfig(format!("invalid --vsock-cid: {raw}"))
                    })?);
            }
            "--vsock-port" => {
                let raw = next_val(args, &mut i, "--vsock-port")?;
                vsock_port = Some(raw.parse().map_err(|_| {
                    VmmError::InvalidConfig(format!("invalid --vsock-port: {raw}"))
                })?);
            }
            "--app-port" => {
                let raw = next_val(args, &mut i, "--app-port")?;
                app_port =
                    Some(raw.parse().map_err(|_| {
                        VmmError::InvalidConfig(format!("invalid --app-port: {raw}"))
                    })?);
            }
            "--cloud-hypervisor" => {
                ch_bin = PathBuf::from(next_val(args, &mut i, "--cloud-hypervisor")?);
            }
            "--virtiofsd" => {
                vfsd_bin = PathBuf::from(next_val(args, &mut i, "--virtiofsd")?);
            }
            other => {
                return Err(VmmError::InvalidConfig(format!("unexpected flag: {other}")));
            }
        }
        i += 1;
    }

    let vsock = match (vsock_cid, vsock_port, app_port) {
        (Some(cid), Some(guest_port), Some(app_port)) => Some(VsockBridge {
            cid,
            guest_port,
            app_port,
        }),
        (None, None, None) if !require_vsock => None,
        _ => {
            return Err(VmmError::InvalidConfig(
                "--vsock-cid, --vsock-port, and --app-port must all be provided together".into(),
            ));
        }
    };

    let (resolved_runtime_dir, run_guard) = match runtime_dir {
        Some(dir) => (dir, None),
        None => {
            let guard = create_private_run_dir(&env::temp_dir(), "alembic-vmm")
                .map_err(|e| VmmError::Io(e.to_string()))?;
            let path = guard.path().to_path_buf();
            (path, Some(guard))
        }
    };

    let cfg = BoxConfig {
        kernel: kernel.ok_or_else(|| VmmError::InvalidConfig("--kernel is required".into()))?,
        initramfs,
        rootfs_dir: rootfs_dir
            .ok_or_else(|| VmmError::InvalidConfig("--rootfs is required".into()))?,
        state: state_dir.map(|host_dir| StateMount {
            host_dir,
            read_only: state_ro,
        }),
        secrets_dir: None,
        vsock,
        egress_vsock: None,
        planner_vsock: None,
        pty_vsock: None,
        memory_mib,
        cpus,
        limits: Some(ResourceLimits::default_for_box(memory_mib)),
        runtime_dir: resolved_runtime_dir,
        command_override,
        cloud_hypervisor_bin: ch_bin,
        virtiofsd_bin: vfsd_bin,
    };
    cfg.validate()?;
    Ok((cfg, Duration::from_secs(timeout_secs), run_guard))
}

fn next_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, VmmError> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| VmmError::InvalidConfig(format!("{flag} requires a value")))
}
