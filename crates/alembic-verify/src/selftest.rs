//! Off-TCB 5-boot QEMU appliance selftest harness.
//!
//! Moved out of `alembic-appliance-init` so shipping appliance initramfs images contain
//! zero test harnesses. Baked only into `testApplianceInitramfs` at `/opt/alembic/test-runner`.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use alembic_ab_boot::update_api::{
    UpdateRequest, UpdateResponse, UpdateResult, call_unix as call_update_unix,
};
use alembic_ab_boot::{GenerationMeta, Slot, sha256_file};
use alembic_control_api::{ControlRequest, ControlResponse, ControlResult, ErrorCode, call_unix};
use alembic_gatekeeper::{
    EgressClass, Integrity, MountIntent, MountSpec, Sensitivity, WorkspaceReq,
};
use alembic_vmm::{
    BoxConfig, CgroupStatus, ResourceLimits, RunningBox, StateMount, boot_box,
    parse_guest_exit_code, stop_box,
};
use state_btrfs::{
    BranchIntent, BtrfsDriver, CoWDriver, DiffKind, DirCopyDriver, StateManager, VolumeMode,
};

pub const SELFTEST_VOLUME: &str = "app";
pub const SELFTEST_BRANCH: &str = "b-selftest";
pub const SELFTEST_FILE: &str = "hello.txt";
pub const SELFTEST_PAYLOAD: &[u8] = b"alembic-m2-persistent-hello\n";
const SQUOTA_TEST_LIMIT_BYTES: u64 = 4 * 1024 * 1024;
const SQUOTA_TEST_MAX_WRITE_BYTES: usize = 16 * 1024 * 1024;
const SQUOTA_TEST_CHUNK_BYTES: usize = 256 * 1024;
const LINUX_ENOSPC: i32 = 28;
const LINUX_EDQUOT: i32 = 122;

/// Boot decision metadata passed from PID 1 (`alembic-appliance-init`) via environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootEnv {
    pub kind: String,
    pub slot: String,
    pub gen_id: String,
    pub version: String,
    pub security_version: String,
    pub failed_slot: String,
}

impl BootEnv {
    pub fn from_process_env() -> Self {
        let get = |k: &str| std::env::var(k).unwrap_or_default();
        Self {
            kind: get("ALEMBIC_BOOT_KIND"),
            slot: get("ALEMBIC_BOOT_SLOT"),
            gen_id: get("ALEMBIC_BOOT_GEN"),
            version: get("ALEMBIC_BOOT_VERSION"),
            security_version: get("ALEMBIC_BOOT_SV"),
            failed_slot: get("ALEMBIC_BOOT_FAILED_SLOT"),
        }
    }
}

fn load_generation_meta(path: &Path) -> Result<GenerationMeta, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read generation metadata {}: {e}", path.display()))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("parse generation metadata {}: {e}", path.display()))
}

fn slot_artifact_path(state_root: &Path, slot: Slot) -> PathBuf {
    state_root.join("slots").join(slot.as_str()).join("gen")
}

fn read_snapshot_file(state_root: &Path, snapshot: &str, file: &str) -> Result<Vec<u8>, String> {
    let state = StateManager::open(state_root, DirCopyDriver)
        .map_err(|e| format!("open state manager at {}: {e}", state_root.display()))?;
    state
        .read_snapshot_file(snapshot, Path::new(file))
        .map_err(|e| format!("read_snapshot_file({snapshot}, {file}): {e}"))
}

fn selftest_workspace(egress: EgressClass) -> WorkspaceReq {
    WorkspaceReq {
        id: "ws-selftest".to_string(),
        integrity: Integrity::Untrusted,
        egress,
        mounts: vec![MountSpec {
            volume_id: SELFTEST_VOLUME.to_string(),
            intent: MountIntent::BranchCommit,
            branch_id: Some(SELFTEST_BRANCH.to_string()),
        }],
        secrets: vec![],
    }
}

fn rpc_ok(socket_path: &Path, req: &ControlRequest) -> Result<ControlResult, String> {
    match call_unix(socket_path, req).map_err(|e| format!("control-api call failed: {e}"))? {
        ControlResponse::Ok { result } => Ok(result),
        ControlResponse::Error { code, message, .. } => {
            Err(format!("control-api error ({code:?}): {message}"))
        }
        ControlResponse::Chunk { .. } => Err("unexpected streaming Chunk response".into()),
    }
}

fn rpc_expect_error(
    socket_path: &Path,
    req: &ControlRequest,
    expected: ErrorCode,
    label: &str,
) -> Result<(), String> {
    match call_unix(socket_path, req)
        .map_err(|e| format!("{label}: control-api call failed: {e}"))?
    {
        ControlResponse::Error { code, .. } if code == expected => Ok(()),
        other => Err(format!(
            "{label}: expected error {expected:?}, got {other:?}"
        )),
    }
}

fn rpc_expect_error_contains(
    socket_path: &Path,
    req: &ControlRequest,
    expected: ErrorCode,
    substr: &str,
    label: &str,
) -> Result<(), String> {
    match call_unix(socket_path, req)
        .map_err(|e| format!("{label}: control-api call failed: {e}"))?
    {
        ControlResponse::Error { code, message, .. }
            if code == expected && message.contains(substr) =>
        {
            Ok(())
        }
        other => Err(format!(
            "{label}: expected error {expected:?} containing {substr:?}, got {other:?}"
        )),
    }
}

fn is_quota_or_enospc_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::StorageFull
        || matches!(err.raw_os_error(), Some(LINUX_ENOSPC | LINUX_EDQUOT))
}

fn flip_first_hex_char(hex: &str) -> String {
    let mut chars: Vec<char> = hex.chars().collect();
    if let Some(first) = chars.first_mut() {
        *first = if *first == '0' { '1' } else { '0' };
    }
    chars.into_iter().collect()
}

fn wait_for_exit_code(
    running: &mut RunningBox,
    timeout: Duration,
) -> Result<(i32, String), String> {
    let deadline = Instant::now() + timeout;
    let vmm_status = loop {
        if let Some(status) = running
            .try_wait_vmm()
            .map_err(|e| format!("poll selftest microVM: {e}"))?
        {
            break status;
        }
        if Instant::now() >= deadline {
            let serial_log = fs::read_to_string(&running.layout().serial_log).unwrap_or_default();
            return Err(format!(
                "selftest microVM timed out after {}s; serial:\n{serial_log}",
                timeout.as_secs()
            ));
        }
        thread::sleep(Duration::from_millis(25));
    };

    let serial_log = fs::read_to_string(&running.layout().serial_log).unwrap_or_default();
    let exit_code = if !vmm_status.success() {
        vmm_status.code().unwrap_or(1)
    } else {
        parse_guest_exit_code(&serial_log).unwrap_or(1)
    };
    Ok((exit_code, serial_log))
}

/// Boot a tiny zero-NIC microVM on `branch_path`, verifying:
/// 1. Strict cgroup v2 placement under `/sys/fs/cgroup/boxes` (`CgroupStatus::Active`),
/// 2. Live `attach_branch` prevents `ControlRequest::CommitBranch` (`"currently mounted"`),
/// 3. Guest drops to `uid=65534` / `gid=65534` with zero effective/bounding capabilities and
///    writes `/var/lib/app/uid_test.txt` cleanly through UID-squashing `virtiofsd`.
fn verify_live_cgroup_nonroot_vm(
    operator_socket: &Path,
    state_root: &Path,
    branch_path: &Path,
) -> Result<(), String> {
    let runtime_dir = PathBuf::from("/run/alembic/selftest-vm");
    let _ = fs::remove_dir_all(&runtime_dir);
    let cfg = BoxConfig {
        kernel: PathBuf::from("/opt/alembic/bzImage"),
        initramfs: Some(PathBuf::from("/opt/alembic/guest-initramfs.cpio.gz")),
        rootfs_dir: PathBuf::from("/opt/alembic/ffi-workspace-busybox"),
        state: Some(StateMount {
            host_dir: branch_path.to_path_buf(),
            read_only: false,
        }),
        secrets_dir: None,
        vsock: None,
        egress_vsock: None,
        memory_mib: 256,
        cpus: 1,
        limits: Some(ResourceLimits {
            cpu_quota_pct: Some(100),
            memory_max_mib: Some(384),
            pids_max: Some(64),
            strict: true,
        }),
        runtime_dir: runtime_dir.clone(),
        command_override: vec![
            "/bin/busybox".to_string(),
            "sh".to_string(),
            "-c".to_string(),
            "id && grep -E '^(CapEff|CapBnd):' /proc/self/status && echo ok > /var/lib/app/uid_test.txt"
                .to_string(),
        ],
        cloud_hypervisor_bin: PathBuf::from("/bin/cloud-hypervisor"),
        virtiofsd_bin: PathBuf::from("/bin/virtiofsd"),
    };

    let mut running = boot_box(&cfg).map_err(|e| format!("selftest boot microVM: {e}"))?;
    let cgroup_ok = matches!(
        running.cgroup_status(),
        CgroupStatus::Active(path) if path.starts_with("/sys/fs/cgroup/boxes")
    );
    if !cgroup_ok {
        let status = running.cgroup_status().clone();
        let _ = stop_box(running);
        return Err(format!(
            "selftest: expected CgroupStatus::Active under /sys/fs/cgroup/boxes, got {status:?}"
        ));
    }

    let mut state = StateManager::open(state_root, BtrfsDriver)
        .map_err(|e| format!("selftest open state for attach_branch: {e}"))?;
    let vmm_pid = running.vmm_pid();
    if let Err(err) = state.attach_branch(SELFTEST_BRANCH, vmm_pid) {
        let _ = stop_box(running);
        return Err(format!("selftest attach_branch failed: {err}"));
    }

    let run_check = (|| -> Result<(i32, String), String> {
        rpc_expect_error_contains(
            operator_socket,
            &ControlRequest::CommitBranch {
                volume: SELFTEST_VOLUME.to_string(),
                branch_id: SELFTEST_BRANCH.to_string(),
                declassify: false,
            },
            ErrorCode::StateError,
            "currently mounted",
            "selftest CommitBranch while attached",
        )?;
        wait_for_exit_code(&mut running, Duration::from_secs(30))
    })();

    let stop_res = stop_box(running).map_err(|e| format!("selftest stop microVM: {e}"));
    let detach_res = state
        .detach_branch(SELFTEST_BRANCH)
        .map_err(|e| format!("selftest detach_branch: {e}"));
    let _ = fs::remove_dir_all(&runtime_dir);

    let (exit_code, serial_log) = run_check?;
    stop_res?;
    detach_res?;

    if exit_code != 0 {
        return Err(format!(
            "selftest microVM exited with code {exit_code}:\n{serial_log}"
        ));
    }
    for required in [
        "uid=65534",
        "gid=65534",
        "CapEff:\t0000000000000000",
        "CapBnd:\t0000000000000000",
    ] {
        if !serial_log.contains(required) {
            return Err(format!(
                "selftest microVM serial missing {required:?}:\n{serial_log}"
            ));
        }
    }
    let uid_test = fs::read_to_string(branch_path.join("uid_test.txt"))
        .map_err(|e| format!("selftest read guest uid_test.txt: {e}"))?;
    if uid_test.trim() != "ok" {
        return Err(format!(
            "selftest unexpected uid_test.txt contents: {uid_test:?}"
        ));
    }

    println!("ALEMBIC_APPLIANCE_CGROUP_ACTIVE=1");
    println!("ALEMBIC_APPLIANCE_GUEST_NONROOT=1");
    let _ = io::stdout().flush();
    Ok(())
}

/// Exercise live Btrfs `squota` enforcement: create a 4 MiB quota-capped subvolume under
/// `<state_root>/branches/qtest`, write non-zero data + `sync_all()` until the kernel enforces
/// `ENOSPC` / `EDQUOT`, then delete the subvolume (exercising `btrfs qgroup destroy`).
fn verify_btrfs_squota_enospc(state_root: &Path) -> Result<(), String> {
    let qtest_dir = state_root.join("branches").join("qtest");
    if qtest_dir.exists() {
        let _ = BtrfsDriver.delete_subvol(state_root, &qtest_dir);
    }

    BtrfsDriver
        .create_subvol(&qtest_dir)
        .map_err(|e| format!("selftest squota create_subvol: {e}"))?;

    let fill_result = (|| -> Result<(), String> {
        BtrfsDriver
            .enable_quota(state_root)
            .map_err(|e| format!("selftest squota enable_quota: {e}"))?;
        BtrfsDriver
            .set_subvol_quota(&qtest_dir, SQUOTA_TEST_LIMIT_BYTES)
            .map_err(|e| format!("selftest squota set_subvol_quota: {e}"))?;

        let fill_path = qtest_dir.join("fill.bin");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&fill_path)
            .map_err(|e| format!("selftest squota open fill.bin: {e}"))?;

        let mut chunk = vec![0u8; SQUOTA_TEST_CHUNK_BYTES];
        let mut hit_quota = false;
        let max_chunks = SQUOTA_TEST_MAX_WRITE_BYTES / SQUOTA_TEST_CHUNK_BYTES;
        for idx in 0..max_chunks {
            for (pos, byte) in chunk.iter_mut().enumerate() {
                *byte = (((idx * 131 + pos * 17) & 0xff) as u8) | 1;
            }
            if let Err(err) = file.write_all(&chunk).and_then(|()| file.sync_all()) {
                if is_quota_or_enospc_error(&err) {
                    hit_quota = true;
                    break;
                }
                return Err(format!(
                    "selftest squota unexpected write/sync error at chunk {idx}: {err}"
                ));
            }
        }
        drop(file);

        if !hit_quota {
            return Err(format!(
                "selftest squota failed to trigger ENOSPC/EDQUOT after writing {SQUOTA_TEST_MAX_WRITE_BYTES} bytes against {SQUOTA_TEST_LIMIT_BYTES}-byte limit"
            ));
        }
        Ok(())
    })();

    let del_res = BtrfsDriver
        .delete_subvol(state_root, &qtest_dir)
        .map_err(|e| format!("selftest squota delete_subvol (qgroup destroy): {e}"));

    fill_result?;
    del_res?;

    println!("ALEMBIC_APPLIANCE_SQUOTA_ENOSPC=1");
    let _ = io::stdout().flush();
    Ok(())
}

fn update_rpc_ok(socket_path: &Path, req: &UpdateRequest) -> Result<UpdateResult, String> {
    match call_update_unix(socket_path, req)
        .map_err(|e| format!("os-update api call failed: {e}"))?
    {
        UpdateResponse::Ok { result } => Ok(result),
        UpdateResponse::Error { message } => Err(format!("os-update api error: {message}")),
    }
}

fn update_rpc_expect_error(
    socket_path: &Path,
    req: &UpdateRequest,
    label: &str,
) -> Result<(), String> {
    match call_update_unix(socket_path, req)
        .map_err(|e| format!("{label}: os-update api call failed: {e}"))?
    {
        UpdateResponse::Error { .. } => Ok(()),
        other => Err(format!("{label}: expected error, got {other:?}")),
    }
}

fn stage_signed_generation(
    os_update_socket: &Path,
    state_root: &Path,
    seed_binary: &Path,
    gen_meta_path: &Path,
    expected_gen_id: &str,
    label: &str,
) -> Result<(), String> {
    let gen_meta = load_generation_meta(gen_meta_path)?;
    let artifact_path = fs::canonicalize(seed_binary).map_err(|e| {
        format!(
            "{label}: canonicalize seed binary {}: {e}",
            seed_binary.display()
        )
    })?;
    let artifact_str = artifact_path.display().to_string();

    match update_rpc_ok(
        os_update_socket,
        &UpdateRequest::StageUpgrade {
            generation: gen_meta.id.clone(),
            version: gen_meta.version,
            artifact_sha256: gen_meta.image_sha256.clone(),
            security_version: gen_meta.security_version,
            signature_hex: gen_meta.signature_hex.clone(),
            artifact_path: artifact_str,
        },
    )? {
        UpdateResult::StageUpgrade { boot }
            if boot.active_slot == Slot::A
                && boot.pending_slot == Some(Slot::B)
                && boot.gen_b.as_ref().map(|g| g.id.as_str()) == Some(expected_gen_id) => {}
        other => return Err(format!("{label}: unexpected StageUpgrade: {other:?}")),
    }

    let slot_b = slot_artifact_path(state_root, Slot::B);
    let slot_b_sha = sha256_file(&slot_b)
        .map_err(|e| format!("{label}: hash installed slot b {}: {e}", slot_b.display()))?;
    if slot_b_sha != gen_meta.image_sha256 {
        return Err(format!(
            "{label}: installed slot b sha256 mismatch (expected={}, got={slot_b_sha})",
            gen_meta.image_sha256
        ));
    }
    Ok(())
}

/// Boot 1 (`selftest`): Control API, Planner denial, live strict cgroup v2 + non-root 0-cap guest
/// with `attach_branch` lock, live 4 MiB Btrfs `squota` `ENOSPC`, commit `hello.txt`,
/// tampered/downgrade `StageUpgrade` rejection, and signed atomic `StageUpgrade` of `gen-2` into Slot B.
pub fn run_selftest(
    operator_socket: &Path,
    planner_socket: &Path,
    os_update_socket: &Path,
    state_root: &Path,
    seed_binary: &Path,
    gen2_meta_path: &Path,
    live_appliance: bool,
) -> Result<(), String> {
    // 1. Status (runtime + OS-owned update endpoint)
    match rpc_ok(operator_socket, &ControlRequest::Status {})? {
        ControlResult::Status { .. } => {}
        other => return Err(format!("selftest: unexpected initial Status: {other:?}")),
    }
    match update_rpc_ok(os_update_socket, &UpdateRequest::Status {})? {
        UpdateResult::Status { boot } if boot.active_slot == Slot::A => {}
        other => {
            return Err(format!(
                "selftest: unexpected initial update Status: {other:?}"
            ));
        }
    }

    // 2. InitVolume("app", Branchable) as Operator (defaults to Sensitive + Trusted in HostPolicy).
    match rpc_ok(
        operator_socket,
        &ControlRequest::InitVolume {
            name: SELFTEST_VOLUME.to_string(),
            mode: VolumeMode::Branchable,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Trusted,
        },
    )? {
        ControlResult::InitVolume { volume }
            if volume.name == SELFTEST_VOLUME && volume.mode == VolumeMode::Branchable => {}
        other => return Err(format!("selftest: unexpected InitVolume: {other:?}")),
    }

    // 3. Planner socket enforcement: cannot mutate labels, cannot commit, cannot self-opt-in restricted egress.
    rpc_expect_error(
        planner_socket,
        &ControlRequest::SetVolumeLabels {
            name: SELFTEST_VOLUME.to_string(),
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Trusted,
        },
        ErrorCode::Unauthorized,
        "selftest planner SetVolumeLabels",
    )?;
    rpc_expect_error(
        planner_socket,
        &ControlRequest::CommitBranch {
            volume: SELFTEST_VOLUME.to_string(),
            branch_id: SELFTEST_BRANCH.to_string(),
            declassify: false,
        },
        ErrorCode::Unauthorized,
        "selftest planner CommitBranch",
    )?;
    rpc_expect_error(
        planner_socket,
        &ControlRequest::BranchVolume {
            volume: SELFTEST_VOLUME.to_string(),
            branch_id: "b-denied".to_string(),
            intent: BranchIntent::Commit,
            workspace: WorkspaceReq {
                id: "ws-restricted".to_string(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::Restricted {
                    policy_id: "unapproved-policy".to_string(),
                },
                mounts: vec![MountSpec {
                    volume_id: SELFTEST_VOLUME.to_string(),
                    intent: MountIntent::BranchCommit,
                    branch_id: Some("b-denied".to_string()),
                }],
                secrets: vec![],
            },
            override_grant: None,
        },
        ErrorCode::PolicyDenied,
        "selftest planner Restricted egress on sensitive volume",
    )?;

    // 4. CheckWorkspace via Planner: admit safe workspace, deny unrestricted exfiltration workspace.
    match rpc_ok(
        planner_socket,
        &ControlRequest::CheckWorkspace {
            workspace: selftest_workspace(EgressClass::None),
            override_grant: None,
        },
    )? {
        ControlResult::CheckWorkspace {
            admitted: true,
            reasons,
            ..
        } if reasons.is_empty() => {}
        other => {
            return Err(format!(
                "selftest: safe CheckWorkspace not admitted: {other:?}"
            ));
        }
    }

    match rpc_ok(
        planner_socket,
        &ControlRequest::CheckWorkspace {
            workspace: selftest_workspace(EgressClass::Unrestricted),
            override_grant: None,
        },
    )? {
        ControlResult::CheckWorkspace {
            admitted: false,
            reasons,
            ..
        } if !reasons.is_empty() => {}
        other => {
            return Err(format!(
                "selftest: exfil CheckWorkspace not denied: {other:?}"
            ));
        }
    }

    // 5. BranchVolume (Planner) -> write hello.txt -> DiffBranch (Planner) -> CommitBranch (Operator).
    let branch_path = match rpc_ok(
        planner_socket,
        &ControlRequest::BranchVolume {
            volume: SELFTEST_VOLUME.to_string(),
            branch_id: SELFTEST_BRANCH.to_string(),
            intent: BranchIntent::Commit,
            workspace: selftest_workspace(EgressClass::None),
            override_grant: None,
        },
    )? {
        ControlResult::BranchVolume { path, .. } => PathBuf::from(path),
        other => return Err(format!("selftest: unexpected BranchVolume: {other:?}")),
    };

    fs::write(branch_path.join(SELFTEST_FILE), SELFTEST_PAYLOAD)
        .map_err(|e| format!("selftest: write {SELFTEST_FILE}: {e}"))?;

    // 5a. Verify live cgroup v2 + UID 65534/0-cap microVM + attach_branch commit guard
    //     (and live Btrfs squota ENOSPC + qgroup destroy) before committing the branch.
    if live_appliance {
        verify_live_cgroup_nonroot_vm(operator_socket, state_root, &branch_path)?;
        verify_btrfs_squota_enospc(state_root)?;
        match update_rpc_ok(os_update_socket, &UpdateRequest::Status {})? {
            UpdateResult::Status { boot } if boot.active_slot == Slot::A => {}
            other => {
                return Err(format!(
                    "selftest: unexpected post-squota update Status: {other:?}"
                ));
            }
        }
    } else {
        let mut dir_state = StateManager::open(state_root, DirCopyDriver)
            .map_err(|e| format!("selftest open dir state for attach_branch: {e}"))?;
        dir_state
            .attach_branch(SELFTEST_BRANCH, std::process::id())
            .map_err(|e| format!("selftest attach_branch: {e}"))?;
        let attach_check = rpc_expect_error_contains(
            operator_socket,
            &ControlRequest::CommitBranch {
                volume: SELFTEST_VOLUME.to_string(),
                branch_id: SELFTEST_BRANCH.to_string(),
                declassify: false,
            },
            ErrorCode::StateError,
            "currently mounted",
            "selftest CommitBranch while attached",
        );
        let detach_res = dir_state
            .detach_branch(SELFTEST_BRANCH)
            .map_err(|e| format!("selftest detach_branch: {e}"));
        attach_check?;
        detach_res?;
    }

    match rpc_ok(
        planner_socket,
        &ControlRequest::DiffBranch {
            volume: SELFTEST_VOLUME.to_string(),
            branch_id: SELFTEST_BRANCH.to_string(),
        },
    )? {
        ControlResult::DiffBranch { entries, .. }
            if entries
                .iter()
                .any(|e| e.path == SELFTEST_FILE && e.kind == DiffKind::Added) => {}
        other => return Err(format!("selftest: unexpected DiffBranch: {other:?}")),
    }

    // Planner still cannot commit the live branch.
    rpc_expect_error(
        planner_socket,
        &ControlRequest::CommitBranch {
            volume: SELFTEST_VOLUME.to_string(),
            branch_id: SELFTEST_BRANCH.to_string(),
            declassify: false,
        },
        ErrorCode::Unauthorized,
        "selftest planner CommitBranch live branch",
    )?;

    match rpc_ok(
        operator_socket,
        &ControlRequest::CommitBranch {
            volume: SELFTEST_VOLUME.to_string(),
            branch_id: SELFTEST_BRANCH.to_string(),
            declassify: false,
        },
    )? {
        ControlResult::CommitBranch { snapshot, .. } if !snapshot.is_empty() => {}
        other => return Err(format!("selftest: unexpected CommitBranch: {other:?}")),
    }

    // 6. Signed StageUpgrade red-team checks + genuine atomic install of gen-2 into Slot B.
    let gen2 = load_generation_meta(gen2_meta_path)?;
    let artifact_path = fs::canonicalize(seed_binary).map_err(|e| {
        format!(
            "selftest: canonicalize seed binary {}: {e}",
            seed_binary.display()
        )
    })?;
    let artifact_str = artifact_path.display().to_string();

    // 6a. Tampered Ed25519 signature MUST be rejected without installing Slot B.
    update_rpc_expect_error(
        os_update_socket,
        &UpdateRequest::StageUpgrade {
            generation: gen2.id.clone(),
            version: gen2.version,
            artifact_sha256: gen2.image_sha256.clone(),
            security_version: gen2.security_version,
            signature_hex: flip_first_hex_char(&gen2.signature_hex),
            artifact_path: artifact_str.clone(),
        },
        "selftest StageUpgrade tampered signature",
    )?;

    // 6b. Security-version downgrade (security_version=0 < min_security_version=1) MUST be rejected.
    update_rpc_expect_error(
        os_update_socket,
        &UpdateRequest::StageUpgrade {
            generation: gen2.id.clone(),
            version: gen2.version,
            artifact_sha256: gen2.image_sha256.clone(),
            security_version: 0,
            signature_hex: gen2.signature_hex.clone(),
            artifact_path: artifact_str,
        },
        "selftest StageUpgrade security_version downgrade",
    )?;

    let slot_b = slot_artifact_path(state_root, Slot::B);
    if slot_b.exists() {
        return Err(format!(
            "selftest: rejected StageUpgrade unexpectedly created {}",
            slot_b.display()
        ));
    }

    // 6c. Genuine pre-signed gen-2 stages atomically and installs slots/b/gen itself.
    stage_signed_generation(
        os_update_socket,
        state_root,
        seed_binary,
        gen2_meta_path,
        "gen-2",
        "selftest",
    )?;

    println!("ALEMBIC_APPLIANCE_SELFTEST=PASS");
    let _ = io::stdout().flush();
    Ok(())
}

/// Boot 2 (`trial-crash`): assert trial boot of `gen-2` on Slot B and exit cleanly without `ConfirmBoot`.
pub fn verify_trial_decision(env: &BootEnv) -> Result<(), String> {
    if env.kind != "trial" || env.slot != "b" || env.gen_id != "gen-2" {
        return Err(format!(
            "trial-crash expected kind=trial slot=b gen=gen-2, got {env:?}"
        ));
    }
    println!("ALEMBIC_APPLIANCE_TRIAL_CRASH=1");
    let _ = io::stdout().flush();
    Ok(())
}

/// Boot 3 (`verify-rollback`): assert automatic rollback to Slot A (`gen-1`), verify `hello.txt`
/// survived on persistent Btrfs via live Control API + `read_snapshot_file`, and stage signed
/// `gen-3` (version=3, sv=3) into Slot B for Boot 4 (respecting Control API's monotonic version invariant).
pub fn run_verify_rollback(
    env: &BootEnv,
    operator_socket: &Path,
    os_update_socket: &Path,
    state_root: &Path,
    seed_binary: &Path,
    gen3_meta_path: &Path,
) -> Result<(), String> {
    if env.kind != "rolled_back"
        || env.slot != "a"
        || env.gen_id != "gen-1"
        || env.failed_slot != "b"
    {
        return Err(format!(
            "verify-rollback expected kind=rolled_back slot=a gen=gen-1 failed_slot=b, got {env:?}"
        ));
    }

    let (volumes, branches) = match rpc_ok(operator_socket, &ControlRequest::Status {})? {
        ControlResult::Status {
            volumes, branches, ..
        } => (volumes, branches),
        other => return Err(format!("verify-rollback: unexpected Status: {other:?}")),
    };

    if !branches.is_empty() {
        return Err(format!(
            "verify-rollback: expected zero leaked branches, found {branches:?}"
        ));
    }

    let boot = match update_rpc_ok(os_update_socket, &UpdateRequest::Status {})? {
        UpdateResult::Status { boot } => boot,
        other => {
            return Err(format!(
                "verify-rollback: unexpected update Status: {other:?}"
            ));
        }
    };
    if boot.active_slot != Slot::A
        || boot.pending_slot.is_some()
        || boot.last_rollback_from != Some(Slot::B)
        || boot.min_security_version != 1
    {
        return Err(format!(
            "verify-rollback: unexpected post-rollback boot state: {boot:?}"
        ));
    }

    let app_vol = volumes
        .iter()
        .find(|v| v.name == SELFTEST_VOLUME)
        .ok_or_else(|| format!("verify-rollback: volume '{SELFTEST_VOLUME}' missing"))?;
    let content = read_snapshot_file(state_root, &app_vol.head, SELFTEST_FILE)?;
    if content != SELFTEST_PAYLOAD {
        return Err(format!(
            "verify-rollback: unexpected {SELFTEST_FILE} content: {:?}",
            String::from_utf8_lossy(&content)
        ));
    }

    // Stage signed gen-3 (version=3, sv=3) into Slot B for Boot 4 (`confirm-trial`).
    stage_signed_generation(
        os_update_socket,
        state_root,
        seed_binary,
        gen3_meta_path,
        "gen-3",
        "verify-rollback",
    )?;

    println!("ALEMBIC_APPLIANCE_ROLLBACK_TEST=PASS");
    let _ = io::stdout().flush();
    Ok(())
}

/// Boot 4 (`confirm-trial`): assert trial boot of `gen-3` on Slot B and call
/// `UpdateRequest::ConfirmBoot { slot: Slot::B }` over `/run/alembic/os-update.sock`.
pub fn run_confirm_trial(env: &BootEnv, os_update_socket: &Path) -> Result<(), String> {
    if env.kind != "trial" || env.slot != "b" || env.gen_id != "gen-3" {
        return Err(format!(
            "confirm-trial expected kind=trial slot=b gen=gen-3, got {env:?}"
        ));
    }

    match update_rpc_ok(
        os_update_socket,
        &UpdateRequest::ConfirmBoot { slot: Slot::B },
    )? {
        UpdateResult::ConfirmBoot { boot }
            if boot.active_slot == Slot::B
                && boot.pending_slot.is_none()
                && boot.min_security_version == 3 => {}
        other => {
            return Err(format!(
                "confirm-trial: unexpected ConfirmBoot response: {other:?}"
            ));
        }
    }

    println!("ALEMBIC_APPLIANCE_CONFIRM_TEST=PASS");
    let _ = io::stdout().flush();
    Ok(())
}

/// Boot 5 (`verify-confirmed`): assert confirmed boot of `gen-3` (version=3, sv=3) on Slot B,
/// verify `hello.txt` is intact on persistent Btrfs via live Control API, and verify a validly
/// signed `security_version=1` downgrade (`seed-gen.json`) is rejected with `ErrorCode::BootError`.
pub fn run_verify_confirmed(
    env: &BootEnv,
    operator_socket: &Path,
    os_update_socket: &Path,
    state_root: &Path,
    seed_binary: &Path,
    seed_gen_meta_path: &Path,
) -> Result<(), String> {
    if env.kind != "confirmed"
        || env.slot != "b"
        || env.gen_id != "gen-3"
        || env.version != "3"
        || env.security_version != "3"
    {
        return Err(format!(
            "verify-confirmed expected kind=confirmed slot=b gen=gen-3 version=3 sv=3, got {env:?}"
        ));
    }

    let (volumes, branches) = match rpc_ok(operator_socket, &ControlRequest::Status {})? {
        ControlResult::Status {
            volumes, branches, ..
        } => (volumes, branches),
        other => return Err(format!("verify-confirmed: unexpected Status: {other:?}")),
    };

    if !branches.is_empty() {
        return Err(format!(
            "verify-confirmed: expected zero leaked branches, found {branches:?}"
        ));
    }

    let boot = match update_rpc_ok(os_update_socket, &UpdateRequest::Status {})? {
        UpdateResult::Status { boot } => boot,
        other => {
            return Err(format!(
                "verify-confirmed: unexpected update Status: {other:?}"
            ));
        }
    };
    if boot.active_slot != Slot::B || boot.pending_slot.is_some() || boot.min_security_version != 3
    {
        return Err(format!(
            "verify-confirmed: unexpected post-confirm boot state: {boot:?}"
        ));
    }

    let app_vol = volumes
        .iter()
        .find(|v| v.name == SELFTEST_VOLUME)
        .ok_or_else(|| format!("verify-confirmed: volume '{SELFTEST_VOLUME}' missing"))?;
    let content = read_snapshot_file(state_root, &app_vol.head, SELFTEST_FILE)?;
    if content != SELFTEST_PAYLOAD {
        return Err(format!(
            "verify-confirmed: unexpected {SELFTEST_FILE} content: {:?}",
            String::from_utf8_lossy(&content)
        ));
    }

    // Verify monotonic security_version=3 floor rejects validly signed sv=1 downgrade (`seed-gen.json`).
    let seed_gen = load_generation_meta(seed_gen_meta_path)?;
    if seed_gen.security_version != 1 {
        return Err(format!(
            "verify-confirmed: expected seed-gen.json security_version=1, got {}",
            seed_gen.security_version
        ));
    }
    let artifact_path = fs::canonicalize(seed_binary).map_err(|e| {
        format!(
            "verify-confirmed: canonicalize seed binary {}: {e}",
            seed_binary.display()
        )
    })?;
    update_rpc_expect_error(
        os_update_socket,
        &UpdateRequest::StageUpgrade {
            generation: seed_gen.id,
            version: seed_gen.version,
            artifact_sha256: seed_gen.image_sha256,
            security_version: seed_gen.security_version,
            signature_hex: seed_gen.signature_hex,
            artifact_path: artifact_path.display().to_string(),
        },
        "verify-confirmed security_version=1 downgrade",
    )?;

    println!("ALEMBIC_APPLIANCE_CONFIRMED_REBOOT=PASS");
    let _ = io::stdout().flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alembic_ab_boot::{
        BootDecision, BootStore, sign_generation, verifying_key_from_signing_key,
    };
    use alembic_control_api::{
        ClientRole, ControlServer, bind_unix_socket, serve_unix_listener_for_role,
    };
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    const TEST_SK: [u8; 32] = [0x01; 32];

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "alembic-verify-selftest-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_signed_meta(
        path: &Path,
        id: &str,
        version: u64,
        security_version: u64,
        binary: &Path,
    ) -> GenerationMeta {
        let sha = sha256_file(binary).unwrap();
        let signed = sign_generation(
            &GenerationMeta {
                id: id.into(),
                image_sha256: sha,
                version,
                security_version,
                signature_hex: String::new(),
            },
            &TEST_SK,
        )
        .unwrap();
        fs::write(path, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();
        signed
    }

    fn env_from_decision(d: &BootDecision) -> BootEnv {
        let g = d.generation();
        let failed_slot = match d {
            BootDecision::RolledBack { failed_slot, .. } => failed_slot.as_str().to_string(),
            _ => String::new(),
        };
        BootEnv {
            kind: d.kind_str().to_string(),
            slot: d.slot().as_str().to_string(),
            gen_id: g.id.clone(),
            version: g.version.to_string(),
            security_version: g.security_version.to_string(),
            failed_slot,
        }
    }

    fn start_test_sockets(
        root: &Path,
        boot_num: u8,
        state_root: &Path,
        boot_store: BootStore,
        vk: [u8; 32],
    ) -> (PathBuf, PathBuf, PathBuf) {
        let mut state = StateManager::open(state_root, DirCopyDriver).unwrap();
        state.cleanup_uncommitted().unwrap();

        let op_sock = root.join(format!("control-{boot_num}.sock"));
        let pl_sock = root.join(format!("planner-{boot_num}.sock"));
        let upd_sock = root.join(format!("os-update-{boot_num}.sock"));
        let op_listener = bind_unix_socket(&op_sock).unwrap();
        let pl_listener = bind_unix_socket(&pl_sock).unwrap();
        let upd_listener = alembic_ab_boot::update_api::bind_unix_socket(&upd_sock).unwrap();
        let server = Arc::new(ControlServer::new(state));
        let op_srv = Arc::clone(&server);
        thread::spawn(move || {
            let _ = serve_unix_listener_for_role(op_listener, op_srv, ClientRole::Operator);
        });
        thread::spawn(move || {
            let _ = serve_unix_listener_for_role(pl_listener, server, ClientRole::Planner);
        });
        let upd_server = Arc::new(alembic_ab_boot::update_api::UpdateServer::new(
            boot_store,
            state_root.to_path_buf(),
            vk,
        ));
        thread::spawn(move || {
            let _ = alembic_ab_boot::update_api::serve_unix_listener_with_auth(
                upd_listener,
                upd_server,
                |_| Ok(()),
            );
        });
        (op_sock, pl_sock, upd_sock)
    }

    #[test]
    fn five_boot_selftest_rollback_confirm_and_downgrade_rejection_end_to_end() {
        let root = temp_dir("five-boot");
        let vk = verifying_key_from_signing_key(&TEST_SK);
        let seed = root.join("alembic-bin");
        fs::write(&seed, b"#!/bin/sh\necho alembic\n").unwrap();
        let seed_meta_path = root.join("seed-gen.json");
        let gen2_meta_path = root.join("gen-2.json");
        let gen3_meta_path = root.join("gen-3.json");
        let gen1 = write_signed_meta(&seed_meta_path, "gen-1", 1, 1, &seed);
        write_signed_meta(&gen2_meta_path, "gen-2", 2, 2, &seed);
        write_signed_meta(&gen3_meta_path, "gen-3", 3, 3, &seed);

        let state_root = root.join("state");
        fs::create_dir_all(state_root.join("slots/a")).unwrap();
        fs::copy(&seed, state_root.join("slots/a/gen")).unwrap();
        let boot_path = state_root.join("boot_state.json");
        BootStore::new(&boot_path).init(Slot::A, gen1).unwrap();

        // Boot 1: selftest (commits hello.txt, stages gen-2 into Slot B).
        {
            let boot_store = BootStore::new(&boot_path);
            let dec = boot_store.select_verified_boot_slot(&vk).unwrap();
            assert_eq!(dec.kind_str(), "confirmed");
            assert_eq!(dec.slot(), Slot::A);
            let (op_sock, pl_sock, upd_sock) =
                start_test_sockets(&root, 1, &state_root, boot_store, vk);
            run_selftest(
                &op_sock,
                &pl_sock,
                &upd_sock,
                &state_root,
                &seed,
                &gen2_meta_path,
                false,
            )
            .unwrap();
        }

        // Boot 2: trial-crash (trial Slot B gen-2, exits without ConfirmBoot).
        {
            let boot_store = BootStore::new(&boot_path);
            let dec = boot_store.select_verified_boot_slot(&vk).unwrap();
            verify_trial_decision(&env_from_decision(&dec)).unwrap();
        }

        // Boot 3: verify-rollback (auto-rollback to Slot A gen-1, hello.txt intact, stages gen-3).
        {
            let boot_store = BootStore::new(&boot_path);
            let dec = boot_store.select_verified_boot_slot(&vk).unwrap();
            let (op_sock, _, upd_sock) = start_test_sockets(&root, 3, &state_root, boot_store, vk);
            run_verify_rollback(
                &env_from_decision(&dec),
                &op_sock,
                &upd_sock,
                &state_root,
                &seed,
                &gen3_meta_path,
            )
            .unwrap();
        }

        // Boot 4: confirm-trial (trial Slot B gen-3, calls ConfirmBoot -> min_security_version=3).
        {
            let boot_store = BootStore::new(&boot_path);
            let dec = boot_store.select_verified_boot_slot(&vk).unwrap();
            let (_, _, upd_sock) = start_test_sockets(&root, 4, &state_root, boot_store, vk);
            run_confirm_trial(&env_from_decision(&dec), &upd_sock).unwrap();
        }

        // Boot 5: verify-confirmed (confirmed Slot B gen-3 sv=3, hello.txt intact, sv=1 downgrade rejected).
        {
            let boot_store = BootStore::new(&boot_path);
            let dec = boot_store.select_verified_boot_slot(&vk).unwrap();
            let (op_sock, _, upd_sock) = start_test_sockets(&root, 5, &state_root, boot_store, vk);
            run_verify_confirmed(
                &env_from_decision(&dec),
                &op_sock,
                &upd_sock,
                &state_root,
                &seed,
                &seed_meta_path,
            )
            .unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }
}
