//! Stage 1 vertical-slice live KVM demo (`alembic-verify demo`).

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use alembic::{
    AlembicError, CommitPolicy, Result, RuntimeAssets, VmmEphemeralRunner, WorkspaceOutcome,
    current_epoch_s, run_gated_workspace,
};
use alembic_gatekeeper::{
    EgressClass, Integrity, MountIntent, MountSpec, Sensitivity, ServiceSpec, SystemSpec,
    VolumeMode as GateVolumeMode, VolumeSpec, WorkspaceReq,
};
use alembic_vmm::vsock::vsock_http_get;
use alembic_vmm::{BoxConfig, ResourceLimits, StateMount, VsockBridge, boot_box, stop_box};
use state_btrfs::{BranchIntent, CoWDriver, StateManager, VolumeMode as StateVolumeMode};

/// Summary printed by `alembic-verify demo` after executing the full Stage 1 Exit Gate.
#[derive(Debug)]
pub struct DemoReport {
    pub service_response_body: String,
    pub rejected_spec_hash: String,
    pub rejected_reasons: Vec<String>,
    pub branches_after_rejection: usize,
    pub workspace_outcome: WorkspaceOutcome,
    pub final_head_snapshot: String,
    pub final_hello_txt: String,
}

fn build_demo_spec(ws_id: &str, branch_id: &str, egress: EgressClass) -> SystemSpec {
    SystemSpec {
        volumes: vec![VolumeSpec {
            id: "notes".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Trusted,
        }],
        secrets: vec![],
        services: vec![ServiceSpec {
            id: "notes-svc".into(),
            integrity: Integrity::Trusted,
            has_ingress: false,
            egress: EgressClass::None,
            mounts: vec![MountSpec {
                volume_id: "notes".into(),
                intent: MountIntent::Ro,
                branch_id: None,
            }],
            secrets: vec![],
        }],
        pipes: vec![],
        active_leases: vec![],
        allowed_restricted_tainted_policies: vec![],
        workspace: WorkspaceReq {
            id: ws_id.into(),
            integrity: Integrity::Untrusted,
            egress,
            mounts: vec![MountSpec {
                volume_id: "notes".into(),
                intent: MountIntent::BranchCommit,
                branch_id: Some(branch_id.into()),
            }],
            secrets: vec![],
        },
        now_epoch_s: current_epoch_s(),
        override_grant: None,
        session_grant: None,
    }
}

pub fn wait_for_vsock_http(
    sock: &Path,
    port: u32,
    path: &str,
    timeout: Duration,
) -> Result<String> {
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();
    while Instant::now() < deadline {
        match vsock_http_get(sock, port, path) {
            Ok(resp) if resp.contains("200 OK") => return Ok(resp),
            Ok(resp) => last_err = format!("unexpected response: {resp}"),
            Err(e) => last_err = e.to_string(),
        }
        thread::sleep(Duration::from_millis(150));
    }
    Err(AlembicError::Invalid(format!(
        "timed out waiting for vsock HTTP service: {last_err}"
    )))
}

/// Runs the full Stage 1 Minimal Vertical Slice end-to-end with real KVM microVMs.
pub fn run_stage1_demo<D: CoWDriver>(
    state_root: &Path,
    driver: D,
    assets: &RuntimeAssets,
    policy: CommitPolicy,
) -> Result<DemoReport> {
    let mut state = StateManager::open(state_root, driver)?;
    let existing = state.status()?;
    let head_snap = if let Some(v) = existing.volumes.iter().find(|v| v.name == "notes") {
        v.head.clone()
    } else {
        let vol = state.init_volume("notes", StateVolumeMode::Branchable)?;
        let seed_branch =
            state.branch_rw_with_intent("notes", &vol.head, "seed-init", BranchIntent::Commit)?;
        fs::write(seed_branch.join("hello.txt"), "hello-from-stage1-seed\n")?;
        state.commit_branch("notes", "seed-init")?
    };

    let svc_run_guard = alembic_vmm::create_private_run_dir(state_root, "runtime-notes-svc")?;
    let svc_cfg = BoxConfig {
        kernel: assets.kernel.clone(),
        initramfs: assets.initramfs.clone(),
        rootfs_dir: assets.notes_svc_rootfs.clone(),
        state: Some(StateMount {
            host_dir: state.snapshot_path(&head_snap),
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
        memory_mib: alembic_vmm::DEFAULT_BOX_MEMORY_MIB,
        cpus: alembic_vmm::DEFAULT_BOX_CPUS,
        limits: Some(ResourceLimits::default_for_box(
            alembic_vmm::DEFAULT_BOX_MEMORY_MIB,
        )),
        runtime_dir: svc_run_guard.path().to_path_buf(),
        command_override: vec![],
        cloud_hypervisor_bin: assets.cloud_hypervisor_bin.clone(),
        virtiofsd_bin: assets.virtiofsd_bin.clone(),
    };
    let running_svc = boot_box(&svc_cfg)?;
    let vsock_sock = running_svc
        .layout()
        .vsock_socket
        .clone()
        .ok_or_else(|| AlembicError::Invalid("missing vsock socket".into()))?;
    let http_resp = wait_for_vsock_http(&vsock_sock, 8080, "/hello.txt", Duration::from_secs(15))?;
    let body = http_resp
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or(&http_resp)
        .trim()
        .to_string();

    let bad_spec = build_demo_spec("bad-exfil-ws", "bad-branch", EgressClass::Unrestricted);
    let ws_run_guard = alembic_vmm::create_private_run_dir(state_root, "runtime-ephemeral")?;
    let ws_runner = VmmEphemeralRunner {
        assets: assets.clone(),
        runtime_dir: ws_run_guard.path().to_path_buf(),
        read_only_state: false,
    };
    let bad_outcome = run_gated_workspace(
        &mut state,
        &ws_runner,
        &bad_spec,
        &[
            "/bin/busybox".into(),
            "sh".into(),
            "-c".into(),
            "echo should-never-run".into(),
        ],
        CommitPolicy::Commit,
        Duration::from_secs(15),
    )?;
    let (rejected_spec_hash, rejected_reasons) = match bad_outcome {
        WorkspaceOutcome::Denied(d) => (
            d.spec_hash,
            d.reasons.iter().map(ToString::to_string).collect(),
        ),
        other => {
            stop_box(running_svc)?;
            return Err(AlembicError::Invalid(format!(
                "expected bad workspace to be denied, got {other:?}"
            )));
        }
    };
    let branches_after_rejection = state.status()?.branches.len();

    let good_spec = build_demo_spec("edit-notes-ws", "edit-branch-1", EgressClass::None);
    let cmd = vec![
        "/bin/busybox".into(),
        "sh".into(),
        "-c".into(),
        "echo 'updated-by-ephemeral-kvm-workspace' > /var/lib/app/hello.txt && echo 'brand-new-note' > /var/lib/app/workspace-note.txt".into(),
    ];
    let ws_outcome = run_gated_workspace(
        &mut state,
        &ws_runner,
        &good_spec,
        &cmd,
        policy,
        Duration::from_secs(20),
    );

    stop_box(running_svc)?;
    let workspace_outcome = ws_outcome?;

    let final_status = state.status()?;
    let final_head_snapshot = final_status
        .volumes
        .iter()
        .find(|v| v.name == "notes")
        .map(|v| v.head.clone())
        .unwrap_or_default();
    let final_hello_txt =
        fs::read_to_string(state.snapshot_path(&final_head_snapshot).join("hello.txt"))?
            .trim()
            .to_string();

    Ok(DemoReport {
        service_response_body: body,
        rejected_spec_hash,
        rejected_reasons,
        branches_after_rejection,
        workspace_outcome,
        final_head_snapshot,
        final_hello_txt,
    })
}
