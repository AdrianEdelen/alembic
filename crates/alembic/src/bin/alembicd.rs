//! Host-installable Alembic capability runtime daemon (`alembicd`).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use alembic::RuntimeAssets;
use alembic::daemon::{DriverKind, VmmWorkspaceExecutor, bind_role_socket, detect_driver};
use alembic_ab_boot::BootStore;
use alembic_control_api::{ClientRole, ControlServer, current_euid, serve_unix_listener_for_role};
use state_btrfs::{BtrfsDriver, CoWDriver, DirCopyDriver, StateManager};

const DEFAULT_ROOT: &str = "/var/lib/alembic";
const DEFAULT_OPERATOR_SOCK: &str = "/run/alembic/control.sock";
const DEFAULT_PLANNER_SOCK: &str = "/run/alembic/planner.sock";

fn env_path(key: &str, default: &str) -> PathBuf {
    env::var_os(key)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn default_assets() -> RuntimeAssets {
    RuntimeAssets {
        kernel: env_path("ALEMBIC_KERNEL", "/opt/alembic/bzImage"),
        initramfs: env::var_os("ALEMBIC_INITRAMFS")
            .map(PathBuf::from)
            .or_else(|| {
                let p = PathBuf::from("/opt/alembic/guest-initramfs.cpio.gz");
                p.exists().then_some(p)
            }),
        notes_svc_rootfs: env_path("ALEMBIC_FFI_NOTES_SVC", "/opt/alembic/ffi-notes-svc"),
        workspace_rootfs: env_path(
            "ALEMBIC_FFI_WORKSPACE",
            "/opt/alembic/ffi-workspace-busybox",
        ),
        sqlite_rootfs: env_path("ALEMBIC_FFI_SQLITE", "/opt/alembic/ffi-sqlite"),
        cloud_hypervisor_bin: env_path("ALEMBIC_CLOUD_HYPERVISOR", "cloud-hypervisor"),
        virtiofsd_bin: env_path("ALEMBIC_VIRTIOFSD", "virtiofsd"),
    }
}

struct DaemonOpts {
    root: PathBuf,
    driver: String,
    operator_sock: PathBuf,
    planner_sock: PathBuf,
    planner_uid: Option<u32>,
    extra_ca_cert: Option<PathBuf>,
}

fn parse_opts(args: &[String]) -> Result<Option<DaemonOpts>, String> {
    let mut opts = DaemonOpts {
        root: env_path("ALEMBIC_STATE_ROOT", DEFAULT_ROOT),
        driver: env::var("ALEMBIC_STATE_DRIVER").unwrap_or_else(|_| "auto".into()),
        operator_sock: env_path("ALEMBIC_CONTROL_SOCK", DEFAULT_OPERATOR_SOCK),
        planner_sock: env_path("ALEMBIC_PLANNER_SOCK", DEFAULT_PLANNER_SOCK),
        planner_uid: None,
        extra_ca_cert: env::var_os("ALEMBIC_EXTRA_CA_CERT").map(PathBuf::from),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(None),
            "--root" if i + 1 < args.len() => {
                opts.root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--driver" if i + 1 < args.len() => {
                opts.driver = args[i + 1].clone();
                i += 2;
            }
            "--operator-sock" if i + 1 < args.len() => {
                opts.operator_sock = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--planner-sock" if i + 1 < args.len() => {
                opts.planner_sock = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--planner-uid" if i + 1 < args.len() => {
                let raw = &args[i + 1];
                opts.planner_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --planner-uid '{raw}': {e}"))?,
                );
                i += 2;
            }
            "--extra-ca-cert" if i + 1 < args.len() => {
                opts.extra_ca_cert = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    Ok(Some(opts))
}

fn print_usage() {
    eprintln!(
        "alembicd — Alembic Host Capability Runtime Daemon\n\
         Usage:\n\
         \x20 alembicd [--root <dir>] [--driver auto|btrfs|dir]\n\
         \x20          [--operator-sock <path>] [--planner-sock <path>]\n\
         \x20          [--planner-uid <uid>] [--extra-ca-cert <pem>]"
    );
}

fn run_with_driver<D: CoWDriver + Send + 'static>(
    driver: D,
    driver_name: &str,
    opts: DaemonOpts,
) -> Result<(), String> {
    let mut state = StateManager::open(&opts.root, driver).map_err(|e| e.to_string())?;
    let report = state.cleanup_uncommitted().map_err(|e| e.to_string())?;
    if !report.dropped_branches.is_empty()
        || !report.released_leases.is_empty()
        || !report.removed_orphans.is_empty()
    {
        eprintln!(
            "alembicd: crash cleanup dropped={} released_leases={} orphans={}",
            report.dropped_branches.len(),
            report.released_leases.len(),
            report.removed_orphans.len()
        );
    }

    let boot_path = opts.root.join("boot_state.json");
    let boot = BootStore::new(&boot_path);
    // Host-mode daemon leaves OS slot upgrades inert unless initialized externally;
    // keep a zero verifying key so unsigned/dev-key StageUpgrade attempts fail closed.
    let boot_vk = [0u8; 32];

    let mut executor = VmmWorkspaceExecutor::new(default_assets(), opts.root.join("runtime"));
    if let Some(ca_path) = &opts.extra_ca_cert {
        let pem = fs::read(ca_path)
            .map_err(|e| format!("read --extra-ca-cert {}: {e}", ca_path.display()))?;
        executor.extra_ca_pem = Some(pem);
    }

    let op_uid = current_euid();
    let planner_uid = opts.planner_uid.unwrap_or(op_uid);
    let server = Arc::new(
        ControlServer::with_config(
            state,
            boot,
            opts.root.clone(),
            boot_vk,
            vec![op_uid],
            vec![planner_uid],
        )
        .with_executor(Arc::new(executor)),
    );
    server.reconcile_policy()?;

    let op_listener = bind_role_socket(&opts.operator_sock, true)
        .map_err(|e| format!("bind operator socket {}: {e}", opts.operator_sock.display()))?;
    let pl_listener = bind_role_socket(&opts.planner_sock, planner_uid == op_uid)
        .map_err(|e| format!("bind planner socket {}: {e}", opts.planner_sock.display()))?;

    eprintln!(
        "alembicd: ready (root={}, driver={driver_name}, operator={}, planner={}, planner_uid={planner_uid})",
        opts.root.display(),
        opts.operator_sock.display(),
        opts.planner_sock.display(),
    );

    let planner_srv = Arc::clone(&server);
    let planner_thread = thread::spawn(move || {
        if let Err(e) = serve_unix_listener_for_role(pl_listener, planner_srv, ClientRole::Planner)
        {
            eprintln!("alembicd: planner listener exited: {e}");
        }
    });

    let op_res = serve_unix_listener_for_role(op_listener, server, ClientRole::Operator);
    let _ = planner_thread.join();
    op_res.map_err(|e| format!("operator listener failed: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let opts = match parse_opts(&args) {
        Ok(Some(o)) => o,
        Ok(None) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("error: {e}");
            print_usage();
            return ExitCode::from(1);
        }
    };

    let kind = match detect_driver(&opts.root, &opts.driver) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let res = match kind {
        DriverKind::Btrfs => run_with_driver(BtrfsDriver, "btrfs", opts),
        DriverKind::Dir => run_with_driver(DirCopyDriver, "dir", opts),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
