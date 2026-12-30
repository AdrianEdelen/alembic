//! Standalone QEMU runtime verification driver for stock `alembicd` (zero `ab-boot` / `appliance-init`).

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use alembic_control_api::{ControlRequest, ControlResponse, ControlResult, ErrorCode, call_unix};
use alembic_gatekeeper::{
    EgressClass, Integrity, MountIntent, MountSpec, Sensitivity, WorkspaceReq,
};
use alembic_vmm::setup_appliance_cgroup_hierarchy;
use state_btrfs::{BranchIntent, VolumeMode};

const STATE_ROOT: &str = "/var/lib/alembic";
const CONTROL_SOCK: &str = "/run/alembic/control.sock";
const PLANNER_SOCK: &str = "/run/alembic/planner.sock";
const CONFIG_PATH: &str = "/etc/alembic/runtime-test.json";
const KEY_PATH: &str = "/run/alembic-test.key";
const PLANNER_UID: u32 = 65534;

fn run_cmd(bin: &str, args: &[&str], stdin_data: Option<&[u8]>) -> Result<(i32, String), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd.spawn().map_err(|e| format!("spawn {bin}: {e}"))?;
    if let Some(bytes) = stdin_data
        && let Some(mut sin) = child.stdin.take()
    {
        sin.write_all(bytes)
            .map_err(|e| format!("write stdin to {bin}: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait {bin}: {e}"))?;
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok((out.status.code().unwrap_or(1), combined))
}

fn run_ctl(sock: &str, args: &[&str], stdin_data: Option<&[u8]>) -> Result<String, String> {
    let mut full = vec!["--socket", sock];
    full.extend_from_slice(args);
    let (code, out) = run_cmd("/bin/alembicctl", &full, stdin_data)?;
    if code != 0 {
        return Err(format!("alembicctl {args:?} exited {code}:\n{out}"));
    }
    Ok(out)
}

fn wait_for_sockets(timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if Path::new(CONTROL_SOCK).exists() && Path::new(PLANNER_SOCK).exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err("timed out waiting for alembicd sockets".into())
}

fn write_test_config() -> Result<(), String> {
    fs::create_dir_all("/etc/alembic").map_err(|e| e.to_string())?;
    let key_hex = "42".repeat(32);
    fs::write(KEY_PATH, format!("{key_hex}\n")).map_err(|e| e.to_string())?;
    fs::set_permissions(KEY_PATH, fs::Permissions::from_mode(0o400)).map_err(|e| e.to_string())?;

    let cfg = serde_json::json!({
        "operator_group": "alembic",
        "planner_uid": PLANNER_UID,
        "planner_group": "alembic-planner",
        "cgroup_strict": true,
        "branch_quota_bytes": 4_194_304u64,
        "secrets_vault": format!("{STATE_ROOT}/vault.json"),
        "secrets_key_file": KEY_PATH,
        "secrets_ram_root": "/dev/shm",
        "assets": {
            "kernel": "/opt/alembic/bzImage",
            "initramfs": "/opt/alembic/guest-initramfs.cpio.gz",
            "workspace_rootfs": "/opt/alembic/ffi-workspace-busybox",
            "cloud_hypervisor_bin": "/bin/cloud-hypervisor",
            "virtiofsd_bin": "/bin/virtiofsd"
        },
        "egress_policies": [],
        "allowed_rootfs": {}
    });
    fs::write(CONFIG_PATH, serde_json::to_string_pretty(&cfg).unwrap()).map_err(|e| e.to_string())
}

fn run_planner_phase() -> Result<(), String> {
    // 1. control.sock must reject UID 65534 via kernel DAC (EACCES).
    match call_unix(Path::new(CONTROL_SOCK), &ControlRequest::Status {}) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
        other => {
            return Err(format!(
                "expected PermissionDenied connecting to control.sock as uid 65534, got {other:?}"
            ));
        }
    }

    // 2. planner.sock permits status.
    match call_unix(Path::new(PLANNER_SOCK), &ControlRequest::Status {})
        .map_err(|e| format!("planner status failed: {e}"))?
    {
        ControlResponse::Ok {
            result: ControlResult::Status { .. },
        } => {}
        other => return Err(format!("unexpected planner status: {other:?}")),
    }

    // 3. Planner cannot call operator-only RPCs.
    let forbidden_ops: Vec<(&str, ControlRequest)> = vec![
        (
            "CommitBranch",
            ControlRequest::CommitBranch {
                volume: "work".into(),
                branch_id: "b-fake".into(),
                declassify: false,
            },
        ),
        (
            "ImportVolume",
            ControlRequest::ImportVolume {
                volume: "work".into(),
                max_bytes: None,
                max_entries: None,
            },
        ),
        (
            "SecretSet",
            ControlRequest::SecretSet {
                id: "evil".into(),
                consumer_id: "agent-1".into(),
                value_hex: "6162".into(),
            },
        ),
        (
            "SetVolumeLabels",
            ControlRequest::SetVolumeLabels {
                name: "work".into(),
                sensitivity: Sensitivity::Public,
                integrity: Integrity::Trusted,
            },
        ),
        (
            "InitVolume",
            ControlRequest::InitVolume {
                name: "evil".into(),
                mode: VolumeMode::Branchable,
                sensitivity: Sensitivity::Public,
                integrity: Integrity::Trusted,
            },
        ),
    ];
    for (label, req) in forbidden_ops {
        match call_unix(Path::new(PLANNER_SOCK), &req)
            .map_err(|e| format!("planner {label} rpc failed: {e}"))?
        {
            ControlResponse::Error {
                code: ErrorCode::Unauthorized,
                ..
            } => {}
            other => {
                return Err(format!(
                    "expected Unauthorized for planner {label}, got {other:?}"
                ));
            }
        }
    }

    // 4. Planner creates a branch on sensitive volume `work`, writes via RunWorkspace,
    //    and reads unified diff via `alembicctl diff` (tainting the planner UID session).
    let pl_ws = WorkspaceReq {
        id: "ws-planner-diff".into(),
        integrity: Integrity::Untrusted,
        egress: EgressClass::None,
        mounts: vec![MountSpec {
            volume_id: "work".into(),
            intent: MountIntent::BranchCommit,
            branch_id: Some("pl-diff-br".into()),
        }],
        secrets: vec![],
    };
    match call_unix(
        Path::new(PLANNER_SOCK),
        &ControlRequest::RunWorkspace {
            volume: "work".into(),
            branch_id: "pl-diff-br".into(),
            intent: BranchIntent::Commit,
            workspace: pl_ws,
            override_grant: None,
            rootfs: None,
            egress_allow: vec![],
            command: vec![
                "/bin/busybox".into(),
                "sh".into(),
                "-c".into(),
                "echo planner-change >> /var/lib/app/readme.txt".into(),
            ],
            timeout_secs: Some(30),
            stream: false,
        },
    )
    .map_err(|e| format!("planner RunWorkspace failed: {e}"))?
    {
        ControlResponse::Ok {
            result: ControlResult::RunWorkspace { exit_code: 0, .. },
        } => {}
        other => return Err(format!("unexpected planner RunWorkspace: {other:?}")),
    }

    let diff_out = run_ctl(PLANNER_SOCK, &["diff", "pl-diff-br"], None)?;
    if !diff_out.contains("+planner-change") {
        return Err(format!("planner unified diff missing change:\n{diff_out}"));
    }

    // 5. After sensitive read/diff, planner session MUST be denied non-none egress.
    let exfil = call_unix(
        Path::new(PLANNER_SOCK),
        &ControlRequest::CheckWorkspace {
            workspace: WorkspaceReq {
                id: "ws-exfil".into(),
                integrity: Integrity::Untrusted,
                egress: EgressClass::Unrestricted,
                mounts: vec![],
                secrets: vec![],
            },
            override_grant: None,
        },
    )
    .map_err(|e| format!("planner CheckWorkspace failed: {e}"))?;
    match exfil {
        ControlResponse::Error {
            code: ErrorCode::PolicyDenied,
            message,
            ..
        } if message.contains("tainted") => {}
        other => {
            return Err(format!(
                "expected tainted PolicyDenied for planner egress, got {other:?}"
            ));
        }
    }

    let _ = call_unix(
        Path::new(PLANNER_SOCK),
        &ControlRequest::DiscardBranch {
            branch_id: "pl-diff-br".into(),
        },
    );
    Ok(())
}

fn run_operator_phase() -> Result<(), String> {
    // Non-root operator in `alembic` (gid 990) must import (.gitignore honored), export
    // files owned by 1000:1000, and be blocked from raw host-path --rootfs without sudo.
    let src = "/tmp/alice/proj";
    let dst = "/tmp/alice/export";
    fs::create_dir_all(src).map_err(|e| e.to_string())?;
    fs::write(format!("{src}/.gitignore"), "ignored.secret\n").map_err(|e| e.to_string())?;
    fs::write(format!("{src}/app.txt"), "nonroot-ok\n").map_err(|e| e.to_string())?;
    fs::write(format!("{src}/ignored.secret"), "should-not-import\n").map_err(|e| e.to_string())?;

    run_ctl(
        CONTROL_SOCK,
        &[
            "volumes",
            "init",
            "alice-vol",
            "--mode",
            "branchable",
            "--sensitivity",
            "public",
            "--integrity",
            "trusted",
        ],
        None,
    )?;
    let imp_out = run_ctl(CONTROL_SOCK, &["volumes", "import", "alice-vol", src], None)?;
    if !imp_out.contains("Imported 'alice-vol'") {
        return Err(format!("unexpected alice import output: {imp_out}"));
    }
    run_ctl(CONTROL_SOCK, &["volumes", "export", "alice-vol", dst], None)?;

    let exported_file = Path::new("/tmp/alice/export/app.txt");
    let meta = fs::metadata(exported_file).map_err(|e| format!("stat exported app.txt: {e}"))?;
    if meta.uid() != 1000 || meta.gid() != 1000 {
        return Err(format!(
            "expected exported file owned by 1000:1000, got {}:{}",
            meta.uid(),
            meta.gid()
        ));
    }
    let body = fs::read_to_string(exported_file).map_err(|e| e.to_string())?;
    if body != "nonroot-ok\n" {
        return Err(format!("unexpected exported body: {body:?}"));
    }
    if Path::new("/tmp/alice/export/ignored.secret").exists() {
        return Err("gitignored file leaked into exported volume".into());
    }

    // Raw host path --rootfs must fail closed.
    let (rc, out) = run_cmd(
        "/bin/alembicctl",
        &[
            "--socket",
            CONTROL_SOCK,
            "run",
            "--volume",
            "alice-vol",
            "--rootfs",
            "/opt/alembic/ffi-workspace-busybox",
            "--no",
            "--",
            "/bin/busybox",
            "true",
        ],
        None,
    )?;
    if rc == 0 {
        return Err(format!(
            "expected raw host --rootfs rejection, got rc=0: {out}"
        ));
    }
    Ok(())
}

fn run_outsider_phase() -> Result<(), String> {
    for (label, sock) in [
        ("control.sock", CONTROL_SOCK),
        ("planner.sock", PLANNER_SOCK),
    ] {
        match call_unix(Path::new(sock), &ControlRequest::Status {}) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
            other => {
                return Err(format!(
                    "expected PermissionDenied for outsider uid 1001 on {label}, got {other:?}"
                ));
            }
        }
    }
    Ok(())
}

fn run_loopback_btrfs_phase() -> Result<(), String> {
    const LOOP_IMG: &str = "/tmp/alembic-loop.img";
    const LOOP_MNT: &str = "/tmp/loop-btrfs";
    const UNMOUNTED_DIR: &str = "/tmp/loop-unmounted";
    const LOOP_OP_SOCK: &str = "/run/alembic/loop-op.sock";
    const LOOP_PL_SOCK: &str = "/run/alembic/loop-pl.sock";

    // 1. Failed-mount fail-closed: explicit `--driver btrfs` on tmpfs MUST exit non-zero
    //    and never silently fall back to `dir` or create `state.json`.
    fs::create_dir_all(UNMOUNTED_DIR).map_err(|e| e.to_string())?;
    let (fail_code, fail_out) = run_cmd(
        "/bin/alembicd",
        &[
            "--root",
            UNMOUNTED_DIR,
            "--driver",
            "btrfs",
            "--operator-sock",
            LOOP_OP_SOCK,
            "--planner-sock",
            LOOP_PL_SOCK,
            "--config",
            CONFIG_PATH,
        ],
        None,
    )?;
    if fail_code == 0 {
        return Err("expected alembicd --driver btrfs on tmpfs to fail closed".into());
    }
    if Path::new(UNMOUNTED_DIR).join("state.json").exists() {
        return Err("failed --driver btrfs startup unexpectedly created state.json".into());
    }
    if !fail_out.contains("refusing to fall back to dir") {
        return Err(format!(
            "unexpected error output for failed-mount --driver btrfs:\n{fail_out}"
        ));
    }

    // 2. Sparse 4 GiB loopback Btrfs (-O squota) image on 1.5 GiB tmpfs -> triggers real
    //    sparse-overcommit warning in `alembicd doctor --json`.
    let img_file = fs::File::create(LOOP_IMG).map_err(|e| format!("create loop img: {e}"))?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(LOOP_IMG, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 loop img: {e}"))?;
    }
    img_file
        .set_len(4 * 1024 * 1024 * 1024)
        .map_err(|e| format!("set sparse loop img len: {e}"))?;
    drop(img_file);

    let (mkfs_code, mkfs_out) =
        run_cmd("/bin/mkfs.btrfs", &["-f", "-O", "squota", LOOP_IMG], None)?;
    if mkfs_code != 0 {
        let _ = fs::remove_file(LOOP_IMG);
        return Err(format!("mkfs.btrfs loopback failed:\n{mkfs_out}"));
    }
    fs::create_dir_all(LOOP_MNT).map_err(|e| e.to_string())?;
    let (mnt_code, mnt_out) = run_cmd(
        "/bin/mount",
        &["-t", "btrfs", "-o", "loop", LOOP_IMG, LOOP_MNT],
        None,
    )?;
    if mnt_code != 0 {
        let _ = fs::remove_file(LOOP_IMG);
        return Err(format!("mount loopback btrfs failed:\n{mnt_out}"));
    }

    let phase_res = (|| -> Result<(), String> {
        let (doc_code, doc_out) = run_cmd(
            "/bin/alembicd",
            &[
                "doctor",
                "--root",
                LOOP_MNT,
                "--driver",
                "btrfs",
                "--config",
                CONFIG_PATH,
                "--json",
            ],
            None,
        )?;
        if doc_code != 0 {
            return Err(format!(
                "loopback doctor failed (exit {doc_code}):\n{doc_out}"
            ));
        }
        let doc_json: serde_json::Value = serde_json::from_str(&doc_out)
            .map_err(|e| format!("parse doctor json: {e}: {doc_out}"))?;
        let checks = doc_json["checks"]
            .as_array()
            .ok_or_else(|| "doctor json missing checks array".to_string())?;
        let storage_ok = checks
            .iter()
            .any(|c| c["name"] == "storage_driver" && c["status"] == "ok");
        let loop_warn = checks
            .iter()
            .any(|c| c["name"] == "loopback_backing" && c["status"] == "warn");
        if !storage_ok || !loop_warn {
            return Err(format!(
                "expected storage_driver=ok and loopback_backing=warn in doctor json:\n{doc_out}"
            ));
        }

        // 3. Spawn alembicd with `--driver btrfs` on loopback image and prove squota ENOSPC.
        let mut daemon = Command::new("/bin/alembicd")
            .args([
                "--root",
                LOOP_MNT,
                "--driver",
                "btrfs",
                "--operator-sock",
                LOOP_OP_SOCK,
                "--planner-sock",
                LOOP_PL_SOCK,
                "--config",
                CONFIG_PATH,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("spawn loopback alembicd: {e}"))?;

        let daemon_test = (|| -> Result<(), String> {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if Path::new(LOOP_OP_SOCK).exists() && Path::new(LOOP_PL_SOCK).exists() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            if !Path::new(LOOP_OP_SOCK).exists() {
                return Err("timed out waiting for loopback alembicd socket".into());
            }
            run_ctl(
                LOOP_OP_SOCK,
                &[
                    "volumes",
                    "init",
                    "loop-work",
                    "--mode",
                    "branchable",
                    "--sensitivity",
                    "public",
                    "--integrity",
                    "trusted",
                ],
                None,
            )?;
            let fill_out = run_ctl(
                LOOP_OP_SOCK,
                &[
                    "run",
                    "--volume",
                    "loop-work",
                    "--no",
                    "--",
                    "/bin/busybox",
                    "sh",
                    "-c",
                    "dd if=/dev/zero of=/var/lib/app/fill.bin bs=1M count=16",
                ],
                None,
            )?;
            if !fill_out.contains("No space left on device")
                && !fill_out.contains("Disk quota exceeded")
            {
                return Err(format!(
                    "expected loopback squota ENOSPC/EDQUOT:\n{fill_out}"
                ));
            }
            let commit_out = run_ctl(
                LOOP_OP_SOCK,
                &[
                    "run",
                    "--volume",
                    "loop-work",
                    "--yes",
                    "--",
                    "/bin/busybox",
                    "sh",
                    "-c",
                    "echo loop-ok > /var/lib/app/ok.txt",
                ],
                None,
            )?;
            if !commit_out.contains("Committed snapshot") {
                return Err(format!(
                    "loopback commit after squota ENOSPC failed:\n{commit_out}"
                ));
            }
            Ok(())
        })();

        let pid_str = daemon.id().to_string();
        let _ = run_cmd("/bin/busybox", &["kill", "-TERM", &pid_str], None);
        let stop = daemon
            .wait()
            .map_err(|e| format!("wait loopback alembicd: {e}"))?;
        daemon_test?;
        if !stop.success() {
            return Err(format!(
                "loopback alembicd exited non-zero on SIGTERM: {stop}"
            ));
        }
        Ok(())
    })();

    let _ = run_cmd("/bin/umount", &[LOOP_MNT], None);
    let _ = fs::remove_file(LOOP_IMG);
    phase_res?;
    println!("ALEMBIC_RUNTIME_LOOPBACK_BTRFS=PASS");
    Ok(())
}

fn run_root_suite() -> Result<(), String> {
    // 1. Move PID 1 out of root cgroup and delegate cpu/memory/pids into /sys/fs/cgroup/boxes.
    let boxes_dir =
        setup_appliance_cgroup_hierarchy(Path::new("/sys/fs/cgroup"), std::process::id())
            .map_err(|e| format!("setup_appliance_cgroup_hierarchy: {e}"))?;
    println!("ALEMBIC_RUNTIME_CGROUP_ROOT={}", boxes_dir.display());

    write_test_config()?;

    // 2. Run `alembicd doctor`.
    let (doc_code, doc_out) = run_cmd(
        "/bin/alembicd",
        &["doctor", "--root", STATE_ROOT, "--config", CONFIG_PATH],
        None,
    )?;
    print!("{doc_out}");
    if doc_code != 0 {
        return Err(format!("alembicd doctor failed (exit {doc_code})"));
    }
    println!("ALEMBIC_RUNTIME_DOCTOR=PASS");

    // 3. Start stock `alembicd` (daemon itself binds control.sock 0o660 root:alembic
    //    and planner.sock 0o660 root:alembic-planner).
    let mut daemon: Child = Command::new("/bin/alembicd")
        .args(["--root", STATE_ROOT, "--config", CONFIG_PATH])
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("spawn alembicd: {e}"))?;

    let suite_res = (|| -> Result<(), String> {
        wait_for_sockets(Duration::from_secs(10))?;
        let op_meta = fs::metadata(CONTROL_SOCK).map_err(|e| e.to_string())?;
        let pl_meta = fs::metadata(PLANNER_SOCK).map_err(|e| e.to_string())?;
        if op_meta.mode() & 0o777 != 0o660 || op_meta.gid() != 990 {
            return Err(format!(
                "expected control.sock mode=0o660 gid=990, got mode=0o{:o} gid={}",
                op_meta.mode() & 0o777,
                op_meta.gid()
            ));
        }
        if pl_meta.mode() & 0o777 != 0o660 || pl_meta.gid() != PLANNER_UID {
            return Err(format!(
                "expected planner.sock mode=0o660 gid={PLANNER_UID}, got mode=0o{:o} gid={}",
                pl_meta.mode() & 0o777,
                pl_meta.gid()
            ));
        }

        // 4. Init volume, import seed dir, set/list secret via stdin.
        fs::create_dir_all("/tmp/seed-repo").map_err(|e| e.to_string())?;
        fs::write("/tmp/seed-repo/readme.txt", "initial-line\n").map_err(|e| e.to_string())?;
        run_ctl(
            CONTROL_SOCK,
            &[
                "volumes",
                "init",
                "work",
                "--mode",
                "branchable",
                "--sensitivity",
                "sensitive",
                "--integrity",
                "trusted",
            ],
            None,
        )?;
        let imp_out = run_ctl(
            CONTROL_SOCK,
            &["volumes", "import", "work", "/tmp/seed-repo"],
            None,
        )?;
        if !imp_out.contains("Imported 'work'") {
            return Err(format!("unexpected import output: {imp_out}"));
        }
        run_ctl(
            CONTROL_SOCK,
            &["secret", "set", "api-key", "--consumer", "agent-1"],
            Some(b"alembic-rt-secret-val\n"),
        )?;
        let sec_ls = run_ctl(CONTROL_SOCK, &["secret", "list"], None)?;
        if !sec_ls.contains("api-key consumer=agent-1") {
            return Err(format!("secret list missing api-key: {sec_ls}"));
        }

        // 5. Run workspace under cgroup_strict=true with reusable --workspace-id + secret + streaming.
        let run_out = run_ctl(
            CONTROL_SOCK,
            &[
                "run",
                "--volume",
                "work",
                "--workspace-id",
                "agent-1",
                "--secret",
                "api-key",
                "--yes",
                "--",
                "/bin/busybox",
                "sh",
                "-c",
                "cat /run/alembic/secrets/api-key && echo && echo patched >> /var/lib/app/readme.txt",
            ],
            None,
        )?;
        if !run_out.contains("alembic-rt-secret-val") || !run_out.contains("Committed snapshot") {
            return Err(format!("unexpected secret/cgroup run output:\n{run_out}"));
        }
        println!("ALEMBIC_RUNTIME_CGROUP_SECRET=PASS");

        // 6. Btrfs squota ENOSPC containment through stock alembicd (4 MiB limit, 16 MiB write).
        let fill_out = run_ctl(
            CONTROL_SOCK,
            &[
                "run",
                "--volume",
                "work",
                "--no",
                "--",
                "/bin/busybox",
                "sh",
                "-c",
                "dd if=/dev/zero of=/var/lib/app/fill.bin bs=1M count=16",
            ],
            None,
        )?;
        if !fill_out.contains("No space left on device")
            && !fill_out.contains("Disk quota exceeded")
        {
            return Err(format!(
                "expected squota ENOSPC/EDQUOT in guest disk-fill output:\n{fill_out}"
            ));
        }
        let post_fill = run_ctl(
            CONTROL_SOCK,
            &[
                "run",
                "--volume",
                "work",
                "--yes",
                "--",
                "/bin/busybox",
                "sh",
                "-c",
                "echo after-enospc >> /var/lib/app/readme.txt",
            ],
            None,
        )?;
        if !post_fill.contains("Committed snapshot") {
            return Err(format!(
                "volume commit after squota ENOSPC failed:\n{post_fill}"
            ));
        }
        println!("ALEMBIC_RUNTIME_SQUOTA_ENOSPC=PASS");

        // 7. Non-root `alembic` operator group (uid 1000, supp gid 990) + outsider (uid 1001).
        fs::create_dir_all("/tmp/alice").map_err(|e| e.to_string())?;
        let (ch_alice_code, ch_alice_out) =
            run_cmd("/bin/busybox", &["chown", "1000:1000", "/tmp/alice"], None)?;
        if ch_alice_code != 0 {
            return Err(format!("chown /tmp/alice failed: {ch_alice_out}"));
        }
        let (op_code, op_out) = run_cmd(
            "/bin/setpriv",
            &[
                "--reuid",
                "1000",
                "--regid",
                "1000",
                "--groups",
                "990",
                "/bin/alembic-runtime-selftest",
                "operator-phase",
            ],
            None,
        )?;
        if op_code != 0 {
            return Err(format!("operator-phase failed (exit {op_code}):\n{op_out}"));
        }
        let (out_code, out_out) = run_cmd(
            "/bin/setpriv",
            &[
                "--reuid",
                "1001",
                "--regid",
                "1001",
                "--clear-groups",
                "/bin/alembic-runtime-selftest",
                "outsider-phase",
            ],
            None,
        )?;
        if out_code != 0 {
            return Err(format!(
                "outsider-phase failed (exit {out_code}):\n{out_out}"
            ));
        }
        println!("ALEMBIC_RUNTIME_NONROOT_OPERATOR=PASS");

        // 8. Cross-UID (65534:65534) planner isolation check.
        let (pl_code, pl_out) = run_cmd(
            "/bin/setpriv",
            &[
                "--reuid",
                "65534",
                "--regid",
                "65534",
                "--clear-groups",
                "/bin/alembic-runtime-selftest",
                "planner-phase",
            ],
            None,
        )?;
        if pl_code != 0 {
            return Err(format!("planner-phase failed (exit {pl_code}):\n{pl_out}"));
        }
        println!("ALEMBIC_RUNTIME_CROSS_UID=PASS");
        Ok(())
    })();

    // Cleanly stop alembicd with SIGTERM.
    let pid_str = daemon.id().to_string();
    let _ = run_cmd("/bin/busybox", &["kill", "-TERM", &pid_str], None);
    let stop_status = daemon.wait().map_err(|e| format!("wait alembicd: {e}"))?;
    suite_res?;
    if !stop_status.success() {
        return Err(format!(
            "alembicd exited non-zero on SIGTERM: {stop_status}"
        ));
    }
    run_loopback_btrfs_phase()?;
    println!("ALEMBIC_RUNTIME_QEMU_TEST=PASS");
    Ok(())
}

pub fn run_main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("operator-phase") => run_operator_phase(),
        Some("outsider-phase") => run_outsider_phase(),
        Some("planner-phase") => run_planner_phase(),
        _ => run_root_suite(),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ALEMBIC_RUNTIME_ERROR={err}");
            ExitCode::from(1)
        }
    }
}
