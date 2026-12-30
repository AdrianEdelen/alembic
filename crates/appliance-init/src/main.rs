//! Pure-Rust PID 1 init for the Alembic Linux+KVM appliance (zero systemd, zero shell `/init`).

#![deny(unsafe_code)]

#[forbid(unsafe_code)]
mod boot;
#[allow(unsafe_code)]
mod sys;

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use alembic_ab_boot::update_api::{UpdateServer, bind_unix_socket, serve_unix_listener_with_auth};
use alembic_ab_boot::{BootDecision, BootStore};
use alembic_control_api::{current_euid, peer_cred};
use boot::{
    BootMode, SlotVerifyError, appliance_env_with_cgroup_strict, collect_sorted_modules, copy_tree,
    ephemeral_ram_enabled, load_min_security_version, load_verifying_key, parse_boot_mode,
    parse_selftest_stage, reclaim_same_dev, select_and_verify_slot, sweep_leftover_tmp_files,
};
use state_btrfs::{BtrfsDriver, CoWDriver, DirCopyDriver, StateManager};

const SWITCHED_MARKER: &str = "/.switched";
const NEWROOT_DIR: &str = "/newroot";
const MODULES_DIR: &str = "/modules";
const STATE_DISK: &str = "/dev/vda";
const STATE_ROOT: &str = "/var/lib/alembic";
const BOOT_STATE_FILE: &str = "/var/lib/alembic/boot_state.json";
const CONTROL_DIR: &str = "/run/alembic";
const CONTROL_SOCK: &str = "/run/alembic/control.sock";
const PLANNER_SOCK: &str = "/run/alembic/planner.sock";
const OS_UPDATE_SOCK: &str = "/run/alembic/os-update.sock";
const SEED_ALEMBICD_BIN: &str = "/bin/alembicd";
const ALEMBIC_CLI_BIN: &str = "/bin/alembic";
const AB_VERIFYING_KEY_FILE: &str = "/etc/alembic/ab-verifying-key.hex";
const AB_MIN_SECURITY_VERSION_FILE: &str = "/etc/alembic/ab-min-security-version";
const SEED_GEN_META_FILE: &str = "/opt/alembic/seed-gen.json";
const TEST_RUNNER_BIN: &str = "/opt/alembic/test-runner";
const DAEMON_READY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateDriver {
    Btrfs,
    Dir,
}

impl StateDriver {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Btrfs => "btrfs",
            Self::Dir => "dir",
        }
    }
}

fn main() {
    let result = run();
    if let Err(err) = &result {
        eprintln!("alembic-appliance-init: fatal: {err}");
    }
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();

    if sys::is_pid_one() {
        let _ = sys::reap_zombies();
        sys::sync_fs();
        let _ = sys::umount(STATE_ROOT);
        sys::poweroff();
    } else if result.is_err() {
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    // Phase 1: Pivot out of initramfs rootfs into a 1536M tmpfs so `virtiofsd --sandbox=namespace`
    // can call `pivot_root(2)` cleanly inside its mount namespace.
    if !Path::new(SWITCHED_MARKER).exists() {
        switch_into_tmpfs()?;
    }

    // Phase 2: Post-switch tmpfs runtime mounts.
    let cgroup_strict = mount_runtime_filesystems()?;

    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();

    // Load all uncompressed `/modules/*.ko` in dependency-sorted order via `finit_module(2)`.
    let modules = collect_sorted_modules(Path::new(MODULES_DIR))
        .map_err(|e| format!("list {MODULES_DIR}: {e}"))?;
    for module in modules {
        sys::load_module(&module).map_err(|e| format!("load {}: {e}", module.display()))?;
    }

    // Mount persistent Btrfs state disk `/dev/vda` (initializing it on first boot).
    // Fail closed if `/dev/vda` is missing unless `alembic.ephemeral_ram=1` is explicitly set.
    let state_driver = mount_state_disk(ephemeral_ram_enabled(&cmdline))?;

    // Load the pinned Ed25519 verifying key and min_security_version floor from immutable initramfs (fail closed).
    let verifying_key = load_verifying_key(Path::new(AB_VERIFYING_KEY_FILE))?;
    let pinned_min_sv = load_min_security_version(Path::new(AB_MIN_SECURITY_VERSION_FILE))?;

    // Clear stale temp files / crashed uncommitted branches BEFORE `select_and_verify_slot()`
    // so space is reclaimed prior to A/B `boot_state.json` writes.
    let boot_store = BootStore::new(BOOT_STATE_FILE);
    sweep_leftover_tmp_files(Path::new(STATE_ROOT));
    reclaim_uncommitted_state(state_driver)?;

    let verified = match select_and_verify_slot(
        Path::new(STATE_ROOT),
        &boot_store,
        Path::new(SEED_ALEMBICD_BIN),
        Path::new(SEED_GEN_META_FILE),
        &verifying_key,
        pinned_min_sv,
    ) {
        Ok(v) => v,
        Err(SlotVerifyError::Sha256Mismatch {
            slot,
            expected,
            actual,
        }) => {
            println!("ALEMBIC_APPLIANCE_ERROR=sha256_mismatch");
            let _ = io::stdout().flush();
            return Err(format!(
                "slot '{slot}' sha256 mismatch (expected={expected}, actual={actual})"
            ));
        }
        Err(SlotVerifyError::SignatureInvalid { detail }) => {
            println!("ALEMBIC_APPLIANCE_ERROR=signature_invalid");
            let _ = io::stdout().flush();
            return Err(format!("boot signature verification failed: {detail}"));
        }
        Err(SlotVerifyError::SecurityVersionDowngrade { min, got }) => {
            println!("ALEMBIC_APPLIANCE_ERROR=security_version_downgrade");
            let _ = io::stdout().flush();
            return Err(format!(
                "boot security version downgrade rejected (min={min}, got={got})"
            ));
        }
        Err(SlotVerifyError::Other(msg)) => return Err(msg),
    };

    let decision = &verified.decision;
    let generation = decision.generation();
    println!(
        "ALEMBIC_APPLIANCE_BOOT kind={} slot={} gen={} version={} sha256_verified=true sig_verified=true security_version={}",
        decision.kind_str(),
        decision.slot(),
        generation.id,
        generation.version,
        generation.security_version,
    );
    let _ = io::stdout().flush();

    // Start the OS-owned A/B update endpoint on its own socket so stock `alembicd`
    // never holds write access to boot slots or update keys.
    let os_update_thread = start_os_update_api(state_driver, boot_store, verifying_key)?;

    println!();
    println!("===================================================");
    println!("  AlembicOS Appliance Booted (Pure-Rust PID 1 — zero systemd)");
    println!(
        "  State disk: {STATE_ROOT} (driver={})",
        state_driver.as_str()
    );
    println!(
        "  Boot slot:  kind={} slot={} gen={} version={} sv={}",
        decision.kind_str(),
        decision.slot(),
        generation.id,
        generation.version,
        generation.security_version
    );
    println!("  OS Update:  {OS_UPDATE_SOCK}");
    println!("  Control:    {CONTROL_SOCK}");
    println!("  Planner:    {PLANNER_SOCK}");
    println!("  Fixtures:   /opt/alembic/fixtures/");
    println!("===================================================");
    let _ = io::stdout().flush();

    let env_vars =
        appliance_env_with_cgroup_strict(STATE_ROOT, state_driver.as_str(), cgroup_strict);

    // Test-only dispatch: runs `/opt/alembic/test-runner <stage>` strictly when present
    // in test initramfs images (never baked into shipping `applianceInitramfs`).
    if let Some(stage) = parse_selftest_stage(&cmdline)
        && Path::new(TEST_RUNNER_BIN).is_file()
    {
        let mut daemon = spawn_alembicd(&verified.slot_binary, state_driver, &env_vars, true)?;
        let failed_slot = match decision {
            BootDecision::RolledBack { failed_slot, .. } => failed_slot.as_str(),
            _ => "",
        };
        let status = Command::new(TEST_RUNNER_BIN)
            .arg(stage)
            .envs(env_vars)
            .env("ALEMBIC_BOOT_KIND", decision.kind_str())
            .env("ALEMBIC_BOOT_SLOT", decision.slot().as_str())
            .env("ALEMBIC_BOOT_GEN", &generation.id)
            .env("ALEMBIC_BOOT_VERSION", generation.version.to_string())
            .env("ALEMBIC_BOOT_SV", generation.security_version.to_string())
            .env("ALEMBIC_BOOT_FAILED_SLOT", failed_slot)
            .env("ALEMBIC_CONTROL_SOCK", CONTROL_SOCK)
            .env("ALEMBIC_PLANNER_SOCK", PLANNER_SOCK)
            .env("ALEMBIC_OS_UPDATE_SOCK", OS_UPDATE_SOCK)
            .env("ALEMBIC_SEED_BINARY", SEED_ALEMBICD_BIN)
            .status()
            .map_err(|e| format!("spawn {TEST_RUNNER_BIN} {stage}: {e}"));
        daemon.stop();
        let _ = sys::reap_zombies();
        let status = status?;
        if !status.success() {
            return Err(format!(
                "{TEST_RUNNER_BIN} {stage} exited with status {status}"
            ));
        }
        return Ok(());
    }

    match parse_boot_mode(&cmdline) {
        BootMode::Headless => {
            let mut daemon = spawn_alembicd(&verified.slot_binary, state_driver, &env_vars, false)?;
            println!("ALEMBIC_APPLIANCE_SLOT_EXEC=1");
            println!("ALEMBIC_APPLIANCE_HEADLESS_READY=1");
            let _ = io::stdout().flush();
            while !os_update_thread.is_finished() {
                match daemon.try_wait() {
                    Ok(Some(status)) => {
                        return Err(format!(
                            "verified slot runtime {} exited unexpectedly: {status}",
                            verified.slot_binary.display()
                        ));
                    }
                    Ok(None) => {}
                    Err(err) => {
                        return Err(format!("wait on slot runtime: {err}"));
                    }
                }
                let _ = sys::reap_zombies();
                thread::sleep(Duration::from_millis(250));
            }
            daemon.stop();
            let _ = sys::reap_zombies();
            let _ = os_update_thread.join();
        }
        BootMode::Demo => {
            let status = Command::new(ALEMBIC_CLI_BIN)
                .args([
                    "demo",
                    "--root",
                    STATE_ROOT,
                    "--driver",
                    state_driver.as_str(),
                ])
                .envs(env_vars)
                .status()
                .map_err(|e| format!("spawn {ALEMBIC_CLI_BIN} demo: {e}"))?;
            let code = status.code().unwrap_or(1);
            println!("ALEMBIC_APPLIANCE_DEMO_EXIT={code}");
            let _ = io::stdout().flush();
        }
        BootMode::Shell => {
            let _ = Command::new(ALEMBIC_CLI_BIN)
                .args([
                    "shell",
                    "--root",
                    STATE_ROOT,
                    "--driver",
                    state_driver.as_str(),
                ])
                .envs(env_vars)
                .status()
                .map_err(|e| format!("spawn {ALEMBIC_CLI_BIN} shell: {e}"))?;
        }
    }

    Ok(())
}

fn reclaim_uncommitted_state(state_driver: StateDriver) -> Result<(), String> {
    match state_driver {
        StateDriver::Btrfs => {
            let mut state = StateManager::open(STATE_ROOT, BtrfsDriver)
                .map_err(|e| format!("open btrfs state manager for cleanup: {e}"))?;
            state
                .cleanup_uncommitted()
                .map_err(|e| format!("state cleanup_uncommitted: {e}"))?;
        }
        StateDriver::Dir => {
            let mut state = StateManager::open(STATE_ROOT, DirCopyDriver)
                .map_err(|e| format!("open dir state manager for cleanup: {e}"))?;
            state
                .cleanup_uncommitted()
                .map_err(|e| format!("state cleanup_uncommitted: {e}"))?;
        }
    }
    Ok(())
}

fn start_os_update_api(
    state_driver: StateDriver,
    boot_store: BootStore,
    verifying_key: [u8; 32],
) -> Result<JoinHandle<()>, String> {
    fs::create_dir_all(CONTROL_DIR).map_err(|e| format!("mkdir {CONTROL_DIR}: {e}"))?;
    fs::set_permissions(CONTROL_DIR, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod {CONTROL_DIR}: {e}"))?;

    if state_driver == StateDriver::Btrfs
        && let Err(err) = BtrfsDriver.enable_quota(Path::new(STATE_ROOT))
    {
        eprintln!(
            "alembic-appliance-init: note: btrfs quota enable on {STATE_ROOT} skipped: {err}"
        );
    }

    let listener = bind_unix_socket(Path::new(OS_UPDATE_SOCK))
        .map_err(|e| format!("bind {OS_UPDATE_SOCK}: {e}"))?;
    let allowed_uid = current_euid();
    let server = Arc::new(UpdateServer::new(
        boot_store,
        PathBuf::from(STATE_ROOT),
        verifying_key,
    ));
    thread::Builder::new()
        .name("os-update-api".to_string())
        .spawn(move || {
            if let Err(err) = serve_unix_listener_with_auth(listener, server, move |stream| {
                match peer_cred(stream) {
                    Ok(cred) if cred.uid == allowed_uid => Ok(()),
                    Ok(cred) => Err(format!(
                        "peer uid {} is not authorized for os-update socket",
                        cred.uid
                    )),
                    Err(e) => Err(format!("peer credential check failed: {e}")),
                }
            }) {
                eprintln!("alembic-appliance-init: os-update-api stopped: {err}");
            }
        })
        .map_err(|e| format!("spawn os-update-api thread: {e}"))
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        match self.0.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_alembicd(
    slot_binary: &Path,
    state_driver: StateDriver,
    env_vars: &[(&'static str, String)],
    dev_same_uid_planner: bool,
) -> Result<ChildGuard, String> {
    let mut cmd = Command::new(slot_binary);
    cmd.args([
        "--root",
        STATE_ROOT,
        "--driver",
        state_driver.as_str(),
        "--operator-sock",
        CONTROL_SOCK,
        "--planner-sock",
        PLANNER_SOCK,
    ]);
    if dev_same_uid_planner {
        cmd.arg("--dev-same-uid-planner");
    } else {
        cmd.args(["--planner-user", "alembic-planner"]);
    }
    let child = cmd
        .envs(env_vars.iter().map(|(k, v)| (*k, v.as_str())))
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", slot_binary.display()))?;
    let mut guard = ChildGuard(Some(child));

    let deadline = Instant::now() + DAEMON_READY_TIMEOUT;
    while !Path::new(CONTROL_SOCK).exists() || !Path::new(PLANNER_SOCK).exists() {
        if let Some(status) = guard
            .try_wait()
            .map_err(|e| format!("poll {}: {e}", slot_binary.display()))?
        {
            return Err(format!(
                "{} exited early with status {status}",
                slot_binary.display()
            ));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for {CONTROL_SOCK} and {PLANNER_SOCK}"
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }
    Ok(guard)
}

fn switch_into_tmpfs() -> Result<(), String> {
    for (src, tgt, fstype) in [
        ("proc", "/proc", "proc"),
        ("sysfs", "/sys", "sysfs"),
        ("devtmpfs", "/dev", "devtmpfs"),
    ] {
        let _ = fs::create_dir_all(tgt);
        sys::mount_fs(src, tgt, fstype, 0, None, true).map_err(|e| format!("mount {tgt}: {e}"))?;
    }

    fs::create_dir_all(NEWROOT_DIR).map_err(|e| format!("mkdir {NEWROOT_DIR}: {e}"))?;
    sys::mount_fs("tmpfs", NEWROOT_DIR, "tmpfs", 0, Some("size=1536M"), false)
        .map_err(|e| format!("mount tmpfs {NEWROOT_DIR}: {e}"))?;

    for entry in ["nix", "opt", "modules", "bin", "etc", "init"] {
        let src = Path::new("/").join(entry);
        if src.symlink_metadata().is_ok() {
            let dst = Path::new(NEWROOT_DIR).join(entry);
            copy_tree(&src, &dst)
                .map_err(|e| format!("copy /{} -> {}: {e}", entry, dst.display()))?;
        }
    }

    for dir in ["proc", "sys", "dev", "tmp", "run", "var/lib/alembic"] {
        fs::create_dir_all(Path::new(NEWROOT_DIR).join(dir))
            .map_err(|e| format!("mkdir {NEWROOT_DIR}/{dir}: {e}"))?;
    }
    fs::write(Path::new(NEWROOT_DIR).join(".switched"), b"1\n")
        .map_err(|e| format!("write {NEWROOT_DIR}/.switched: {e}"))?;

    for sub in ["proc", "sys", "dev"] {
        let src = format!("/{sub}");
        let dst = format!("{NEWROOT_DIR}/{sub}");
        sys::mount_move(&src, &dst).map_err(|e| format!("move {src} -> {dst}: {e}"))?;
    }

    // Reclaim old initramfs RAM before overmounting `/` with the new tmpfs.
    if let Ok(root_meta) = fs::symlink_metadata("/") {
        reclaim_same_dev(
            Path::new("/"),
            root_meta.dev(),
            &["newroot", "proc", "sys", "dev"],
        );
    }

    std::env::set_current_dir(NEWROOT_DIR).map_err(|e| format!("chdir {NEWROOT_DIR}: {e}"))?;
    sys::mount_move(".", "/").map_err(|e| format!("mount --move . /: {e}"))?;
    sys::chroot_cwd().map_err(|e| format!("chroot .: {e}"))?;

    // Guarantee `PATH=/bin` in post-switch PID 1 so in-process `BtrfsDriver` resolves `btrfs`.
    let err = Command::new("/init").env("PATH", "/bin").exec();
    Err(format!("exec /init after switch_root: {err}"))
}

fn mount_runtime_filesystems() -> Result<bool, String> {
    for dir in ["/dev/pts", "/dev/shm", "/tmp", "/run", STATE_ROOT] {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {dir}: {e}"))?;
    }
    for (src, tgt, fstype) in [
        ("devpts", "/dev/pts", "devpts"),
        ("tmpfs", "/dev/shm", "tmpfs"),
        ("tmpfs", "/tmp", "tmpfs"),
        ("tmpfs", "/run", "tmpfs"),
    ] {
        sys::mount_fs(src, tgt, fstype, 0, None, true).map_err(|e| format!("mount {tgt}: {e}"))?;
    }
    let _ = fs::create_dir_all("/sys/fs/cgroup");
    let mut cgroup_strict = false;
    match sys::mount_fs("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, None, true) {
        Ok(()) => {
            match alembic_vmm::setup_appliance_cgroup_hierarchy(
                Path::new("/sys/fs/cgroup"),
                std::process::id(),
            ) {
                Ok(boxes_dir) => {
                    println!(
                        "alembic-appliance-init: cgroup v2 hierarchy ready at {}",
                        boxes_dir.display()
                    );
                    cgroup_strict = true;
                }
                Err(err) => {
                    eprintln!(
                        "alembic-appliance-init: warning: setup cgroup v2 hierarchy failed (cgroup_strict=false): {err}"
                    );
                }
            }
        }
        Err(err) => {
            eprintln!(
                "alembic-appliance-init: warning: mount /sys/fs/cgroup (cgroup2) skipped (cgroup_strict=false): {err}"
            );
        }
    }
    Ok(cgroup_strict)
}

fn wait_for_block_device(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(meta) = fs::metadata(path)
            && meta.file_type().is_block_device()
        {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Returns true strictly when the first 128 KiB of `path` (covering MBR/GPT and the
/// 64 KiB Btrfs superblock) are all zero bytes, proving the disk is genuinely uninitialized.
fn is_blank_disk(path: &Path) -> Result<bool, String> {
    let mut f =
        File::open(path).map_err(|e| format!("open {} to probe blankness: {e}", path.display()))?;
    let mut buf = [0u8; 8192];
    let mut remaining = 128 * 1024usize;
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = f
            .read(&mut buf[..to_read])
            .map_err(|e| format!("read {} header: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        remaining -= n;
    }
    Ok(true)
}

fn mount_state_disk(ephemeral_ram: bool) -> Result<StateDriver, String> {
    let disk = Path::new(STATE_DISK);
    if !wait_for_block_device(disk, Duration::from_secs(3)) {
        if ephemeral_ram {
            return Ok(StateDriver::Dir);
        }
        return Err(format!(
            "state disk {STATE_DISK} missing (refusing silent RAM fallback; pass alembic.ephemeral_ram=1 to override)"
        ));
    }

    if let Err(mount_err) = sys::mount_fs(STATE_DISK, STATE_ROOT, "btrfs", 0, None, false) {
        // Fail closed: NEVER format a non-blank disk on a transient or corrupt mount error.
        if !is_blank_disk(disk)? {
            return Err(format!(
                "refusing to format non-blank state disk {STATE_DISK} after Btrfs mount error: {mount_err}"
            ));
        }
        let status = Command::new("/bin/mkfs.btrfs")
            .args(["-q", "-O", "squota", "-L", "alembic-state", STATE_DISK])
            .env("PATH", "/bin")
            .status()
            .map_err(|e| format!("run mkfs.btrfs on {STATE_DISK}: {e}"))?;
        if !status.success() {
            return Err(format!("mkfs.btrfs exited with {status}"));
        }
        sys::mount_fs(STATE_DISK, STATE_ROOT, "btrfs", 0, None, false)
            .map_err(|e| format!("mount freshly formatted btrfs {STATE_DISK}: {e}"))?;
    }
    Ok(StateDriver::Btrfs)
}
