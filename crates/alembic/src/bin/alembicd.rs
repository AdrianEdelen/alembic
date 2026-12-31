//! Host-installable Alembic capability runtime daemon (`alembicd`).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;

use alembic::RuntimeAssets;
use alembic::daemon::{
    DaemonConfig, DaemonImageManager, DaemonSecretManager, DriverKind, VmmWorkspaceExecutor,
    bind_role_socket_with_group, check_loopback_backing_permissions, default_transfer_limits,
    detect_driver, format_doctor_report, run_doctor, sweep_stale_runtime_dirs,
};
use alembic_control_api::{
    ClientRole, ControlServer, current_euid, install_shutdown_handler, resolve_group_gid_from_etc,
    resolve_user_from_passwd, serve_unix_listener_while,
};
use alembic_egress_proxy::build_tls_client_config;
use alembic_gatekeeper::SecretSpec;
use alembic_oci_fetcher::OciCacheStore;
use alembic_secret_broker::{
    SecretVault, decode_key_bytes, is_ram_backed_mount, sweep_stale_ram_dirs,
};
use state_btrfs::{BtrfsDriver, CoWDriver, DirCopyDriver, StateManager};

const DEFAULT_ROOT: &str = "/var/lib/alembic";
const DEFAULT_OPERATOR_SOCK: &str = "/run/alembic/control.sock";
const DEFAULT_PLANNER_SOCK: &str = "/run/alembic/planner.sock";
const DEFAULT_SECRETS_RAM_ROOT: &str = "/run/alembic/secrets-ram";

fn env_path(key: &str, default: &str) -> PathBuf {
    env::var_os(key)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

struct DaemonOpts {
    root: PathBuf,
    driver: String,
    operator_sock: PathBuf,
    operator_group: Option<String>,
    operator_gid: Option<u32>,
    planner_sock: PathBuf,
    planner_uid: Option<u32>,
    planner_user: Option<String>,
    planner_group: Option<String>,
    planner_gid: Option<u32>,
    dev_same_uid_planner: bool,
    extra_ca_cert: Option<PathBuf>,
    config_path: Option<PathBuf>,
    doctor: bool,
    json: bool,
}

fn parse_opts(args: &[String]) -> Result<Option<DaemonOpts>, String> {
    let (doctor, rest) = match args.first().map(String::as_str) {
        Some("doctor") => (true, &args[1..]),
        _ => (false, args),
    };
    let mut opts = DaemonOpts {
        root: env_path("ALEMBIC_STATE_ROOT", DEFAULT_ROOT),
        driver: env::var("ALEMBIC_STATE_DRIVER").unwrap_or_else(|_| "auto".into()),
        operator_sock: env_path("ALEMBIC_CONTROL_SOCK", DEFAULT_OPERATOR_SOCK),
        operator_group: None,
        operator_gid: None,
        planner_sock: env_path("ALEMBIC_PLANNER_SOCK", DEFAULT_PLANNER_SOCK),
        planner_uid: None,
        planner_user: None,
        planner_group: None,
        planner_gid: None,
        dev_same_uid_planner: false,
        extra_ca_cert: env::var_os("ALEMBIC_EXTRA_CA_CERT").map(PathBuf::from),
        config_path: env::var_os("ALEMBIC_CONFIG").map(PathBuf::from),
        doctor,
        json: false,
    };
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "-h" | "--help" => return Ok(None),
            "--json" if opts.doctor => {
                opts.json = true;
                i += 1;
            }
            "--root" if i + 1 < rest.len() => {
                opts.root = PathBuf::from(&rest[i + 1]);
                i += 2;
            }
            "--driver" if i + 1 < rest.len() => {
                opts.driver = rest[i + 1].clone();
                i += 2;
            }
            "--operator-sock" if i + 1 < rest.len() => {
                opts.operator_sock = PathBuf::from(&rest[i + 1]);
                i += 2;
            }
            "--operator-group" if i + 1 < rest.len() => {
                opts.operator_group = Some(rest[i + 1].clone());
                i += 2;
            }
            "--operator-gid" if i + 1 < rest.len() => {
                let raw = &rest[i + 1];
                opts.operator_gid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --operator-gid '{raw}': {e}"))?,
                );
                i += 2;
            }
            "--planner-sock" if i + 1 < rest.len() => {
                opts.planner_sock = PathBuf::from(&rest[i + 1]);
                i += 2;
            }
            "--planner-uid" if i + 1 < rest.len() => {
                let raw = &rest[i + 1];
                opts.planner_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --planner-uid '{raw}': {e}"))?,
                );
                i += 2;
            }
            "--planner-user" if i + 1 < rest.len() => {
                opts.planner_user = Some(rest[i + 1].clone());
                i += 2;
            }
            "--planner-group" if i + 1 < rest.len() => {
                opts.planner_group = Some(rest[i + 1].clone());
                i += 2;
            }
            "--planner-gid" if i + 1 < rest.len() => {
                let raw = &rest[i + 1];
                opts.planner_gid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --planner-gid '{raw}': {e}"))?,
                );
                i += 2;
            }
            "--dev-same-uid-planner" => {
                opts.dev_same_uid_planner = true;
                i += 1;
            }
            "--extra-ca-cert" if i + 1 < rest.len() => {
                opts.extra_ca_cert = Some(PathBuf::from(&rest[i + 1]));
                i += 2;
            }
            "--config" if i + 1 < rest.len() => {
                opts.config_path = Some(PathBuf::from(&rest[i + 1]));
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
         \x20 alembicd [--root <dir>] [--driver auto|btrfs|dir] [--config <json>]\n\
         \x20          [--operator-sock <path>] [--operator-group <name> | --operator-gid <gid>]\n\
         \x20          [--planner-sock <path>] [--planner-group <name> | --planner-gid <gid>]\n\
         \x20          [--planner-uid <uid> | --planner-user <name> | --dev-same-uid-planner]\n\
         \x20          [--extra-ca-cert <pem>]\n\
         \x20 alembicd doctor [--root <dir>] [--driver auto|btrfs|dir] [--config <json>] [--json]"
    );
}

fn run_with_driver<D: CoWDriver + Send + 'static>(
    driver: D,
    driver_kind: DriverKind,
    driver_name: &str,
    opts: DaemonOpts,
) -> Result<(), String> {
    let cfg = match &opts.config_path {
        Some(path) => DaemonConfig::load(path)?,
        None => DaemonConfig::default(),
    };

    check_loopback_backing_permissions(&opts.root)?;

    fs::create_dir_all(&opts.root)
        .map_err(|e| format!("create state root {}: {e}", opts.root.display()))?;
    let _daemon_lock =
        alembic_gatekeeper::persist::AtomicFileLock::acquire(&opts.root.join("alembicd.lock"))
            .map_err(|e| {
                format!(
                    "failed acquiring singleton daemon lock on {}: {e}",
                    opts.root.display()
                )
            })?;

    let mut state = StateManager::open(&opts.root, driver).map_err(|e| e.to_string())?;
    let quota_bytes = cfg.branch_quota_bytes.or_else(|| {
        env::var("ALEMBIC_BRANCH_QUOTA_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&b| b > 0)
    });
    state.set_branch_quota(quota_bytes);
    state.set_import_limits(default_transfer_limits(&cfg));
    let report = state
        .cleanup_dead_uncommitted()
        .map_err(|e| e.to_string())?;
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

    if !Path::new("/dev/kvm").exists() {
        return Err("missing /dev/kvm: KVM hardware virtualization is required".into());
    }

    let shutdown = install_shutdown_handler();
    let assets = RuntimeAssets::resolve(Some(&cfg.assets));
    let oci_cache = OciCacheStore::new(opts.root.join("oci/cache.json"));
    let mut executor = VmmWorkspaceExecutor::new(assets.clone(), opts.root.join("runtime"));
    executor.oci_cache = Some(oci_cache.clone());
    executor.cgroup_strict = cfg.effective_cgroup_strict();
    for pol in cfg.egress_policies {
        executor.egress_policies.insert(pol.policy_id.clone(), pol);
    }
    executor.allowed_rootfs = cfg.allowed_rootfs;
    if let Some(m) = cfg.box_memory_mib {
        executor.box_memory_mib = m;
    }
    if let Some(m) = cfg.agent_memory_mib {
        executor.agent_memory_mib = m;
    }
    if let Some(c) = cfg.box_cpus {
        executor.box_cpus = c;
    }
    if let Some(p) = cfg.box_pids_max {
        executor.box_pids_max = p;
    }
    executor.egress_io_timeout = cfg
        .egress_io_timeout_secs
        .map(|s| std::time::Duration::from_secs(s.clamp(1, 300)));
    executor.shutdown = Some(shutdown);

    // Sweep stale per-run dirs (including Unix domain sockets) left behind by a prior SIGKILL/crash.
    let swept_rt = sweep_stale_runtime_dirs(
        &opts.root.join("runtime"),
        &["run-", "agent-", "oci-fetcher-"],
    );
    if swept_rt > 0 {
        eprintln!("alembicd: swept {swept_rt} stale runtime dir(s) from prior crash");
    }

    let mut secret_manager: Option<Arc<DaemonSecretManager>> = None;
    if let (Some(vault_path), Some(key_path)) = (&cfg.secrets_vault, &cfg.secrets_key_file) {
        let ram_root = cfg
            .secrets_ram_root
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SECRETS_RAM_ROOT));
        if !ram_root.exists() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&ram_root)
                .map_err(|e| format!("create secrets_ram_root {}: {e}", ram_root.display()))?;
        }
        if !is_ram_backed_mount(&ram_root) {
            return Err(format!(
                "secrets_ram_root {} is not a verified tmpfs/ramfs mount",
                ram_root.display()
            ));
        }
        let swept = sweep_stale_ram_dirs(&ram_root, "alembic-sec-");
        if swept > 0 {
            eprintln!("alembicd: swept {swept} stale secret RAM dir(s) from prior crash");
        }
        let existing_policy = state.policy().map_err(|e| e.to_string())?;
        if !vault_path.exists() && !existing_policy.secrets.is_empty() {
            return Err(format!(
                "secrets_vault {} is missing while host policy declares {} secret(s); refusing to clear policy",
                vault_path.display(),
                existing_policy.secrets.len()
            ));
        }
        let key_bytes = fs::read(key_path)
            .map_err(|e| format!("read secrets_key_file {}: {e}", key_path.display()))?;
        let master_key = decode_key_bytes(&key_bytes)
            .map_err(|e| format!("decode secrets_key_file {}: {e}", key_path.display()))?;
        let vault = SecretVault::open(vault_path, master_key)
            .map_err(|e| format!("open secrets_vault {}: {e}", vault_path.display()))?;
        let declared_secrets: Vec<SecretSpec> = vault
            .list()
            .into_iter()
            .map(|(id, _)| SecretSpec { id: id.to_string() })
            .collect();
        state
            .update_policy(|policy| {
                policy.secrets.clear();
                for secret in declared_secrets {
                    policy.upsert_secret(secret)?;
                }
                Ok(())
            })
            .map_err(|e| format!("sync vault secrets into host policy: {e}"))?;
        let shared_vault = Arc::new(Mutex::new(vault));
        secret_manager = Some(Arc::new(DaemonSecretManager::new(Arc::clone(
            &shared_vault,
        ))));
        executor.secret_vault = Some((shared_vault, ram_root));
    }

    let extra_ca_pem = if let Some(ca_path) = &opts.extra_ca_cert.or(cfg.extra_ca_cert) {
        let pem = fs::read(ca_path)
            .map_err(|e| format!("read --extra-ca-cert {}: {e}", ca_path.display()))?;
        build_tls_client_config(Some(&pem))
            .map_err(|e| format!("invalid --extra-ca-cert {}: {e}", ca_path.display()))?;
        executor.extra_ca_pem = Some(pem.clone());
        Some(pem)
    } else {
        None
    };

    let mut image_manager_inner = DaemonImageManager::new(
        opts.root.clone(),
        opts.root.join("runtime"),
        driver_kind,
        assets,
        oci_cache,
    );
    image_manager_inner.branch_quota_bytes = quota_bytes;
    image_manager_inner.cgroup_strict = executor.cgroup_strict;
    image_manager_inner.extra_ca_pem = extra_ca_pem;
    image_manager_inner.shutdown = Some(shutdown);
    let image_manager = Arc::new(image_manager_inner);

    let op_uid = current_euid();
    let operator_gid = if let Some(gid) = opts.operator_gid.or(cfg.operator_gid) {
        Some(gid)
    } else if let Some(ref group) = opts.operator_group.or(cfg.operator_group) {
        Some(resolve_group_gid_from_etc(group)?)
    } else {
        None
    };

    let planner_user_resolved = opts.planner_user.as_deref().or(cfg.planner_user.as_deref());
    let (planner_uid, planner_primary_gid) = if let Some(uid) = opts.planner_uid.or(cfg.planner_uid)
    {
        (uid, None)
    } else if let Some(user) = planner_user_resolved {
        let (uid, pgid) = resolve_user_from_passwd(user)?;
        (uid, Some(pgid))
    } else if opts.dev_same_uid_planner {
        eprintln!(
            "alembicd: warning: --dev-same-uid-planner active; planner.sock shares operator UID {op_uid}"
        );
        (op_uid, None)
    } else {
        return Err(
                "planner identity required: pass --planner-uid <uid>, --planner-user <name>, set planner_uid/planner_user in config, or pass --dev-same-uid-planner for local dev"
                    .into(),
            );
    };
    let planner_gid = if planner_uid == op_uid {
        None
    } else if let Some(gid) = opts.planner_gid.or(cfg.planner_gid) {
        Some(gid)
    } else if let Some(ref group) = opts.planner_group.or(cfg.planner_group) {
        Some(resolve_group_gid_from_etc(group)?)
    } else {
        planner_primary_gid
    };

    if planner_uid != op_uid && operator_gid.is_some() && operator_gid == planner_gid {
        return Err(
            "operator_group and planner_group must be distinct when planner_uid != operator_uid (fail closed)"
                .into(),
        );
    }

    let executor = Arc::new(executor);
    let ws_exec: Arc<dyn alembic_control_api::WorkspaceExecutor> = executor.clone();
    let ag_exec: Arc<dyn alembic_control_api::AgentSessionExecutor> = executor;
    let mut ctl = ControlServer::with_uids(state, vec![op_uid], vec![planner_uid])
        .with_operator_gids(operator_gid.into_iter().collect())
        .with_executor(ws_exec)
        .with_agent_executor(ag_exec)
        .with_image_manager(image_manager);
    if let Some(sm) = secret_manager {
        ctl = ctl.with_secret_manager(sm);
    }
    let server = Arc::new(ctl);
    server.reconcile_policy()?;

    let op_listener = bind_role_socket_with_group(&opts.operator_sock, operator_gid)
        .map_err(|e| format!("bind operator socket {}: {e}", opts.operator_sock.display()))?;
    let pl_listener = bind_role_socket_with_group(&opts.planner_sock, planner_gid)
        .map_err(|e| format!("bind planner socket {}: {e}", opts.planner_sock.display()))?;

    eprintln!(
        "alembicd: ready (root={}, driver={driver_name}, operator={} (gid={operator_gid:?}), planner={} (uid={planner_uid}, gid={planner_gid:?}))",
        opts.root.display(),
        opts.operator_sock.display(),
        opts.planner_sock.display(),
    );

    let planner_srv = Arc::clone(&server);
    let planner_thread = thread::spawn(move || {
        if let Err(e) =
            serve_unix_listener_while(pl_listener, planner_srv, ClientRole::Planner, || {
                shutdown.load(Ordering::Acquire)
            })
        {
            eprintln!("alembicd: planner listener exited: {e}");
        }
    });

    let op_res = serve_unix_listener_while(op_listener, server, ClientRole::Operator, || {
        shutdown.load(Ordering::Acquire)
    });
    let _ = planner_thread.join();
    let _ = fs::remove_file(&opts.operator_sock);
    let _ = fs::remove_file(&opts.planner_sock);
    eprintln!("alembicd: shut down cleanly");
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

    if opts.doctor {
        let cfg = match &opts.config_path {
            Some(path) => match DaemonConfig::load(path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(1);
                }
            },
            None => DaemonConfig::default(),
        };
        let report = run_doctor(&opts.root, &opts.driver, &cfg);
        if opts.json {
            match serde_json::to_string_pretty(&report) {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("error: serialize doctor report: {e}");
                    return ExitCode::from(1);
                }
            }
        } else {
            print!("{}", format_doctor_report(&report));
        }
        return if report.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }

    let kind = match detect_driver(&opts.root, &opts.driver) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let res = match kind {
        DriverKind::Btrfs => run_with_driver(BtrfsDriver, kind, "btrfs", opts),
        DriverKind::Dir => run_with_driver(DirCopyDriver, kind, "dir", opts),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
