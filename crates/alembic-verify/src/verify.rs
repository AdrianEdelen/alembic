//! Live KVM end-to-end verification, red-team, and SIGKILL/DoS chaos harnesses.
//! Lives off-TCB in `alembic-verify` so shipping `alembic` carries zero test harnesses or `test-hooks`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::demo::wait_for_vsock_http;
use alembic::{
    AlembicError, CommitPolicy, EphemeralRunner, Result, RuntimeAssets, VmmEphemeralRunner,
    WorkspaceOutcome, WorkspaceRuntime, current_epoch_s, format_diff_line, run_gated_workspace,
    run_gated_workspace_with_runtime,
};
use alembic_egress_proxy::{
    AllowedTarget, EgressPolicy, ProxyConfig, ProxyServer, serve_unix_listener_until,
};
use alembic_gatekeeper::{
    ActiveLease, EgressClass, Integrity, LeaseKind, MountIntent, MountSpec, SecretSpec,
    Sensitivity, ServiceSpec, SystemSpec, VolumeMode as GateVolumeMode, VolumeSpec, WorkspaceReq,
    admit_workspace,
};
use alembic_ingress_proxy::{
    IngressConfig, IngressRoute, IngressServer, IngressServerConfig, serve_tcp,
};
use alembic_secret_broker::{SecretError, SecretVault, is_ram_backed_mount, sweep_stale_ram_dirs};
use alembic_vmm::vsock::vsock_http_get;
use alembic_vmm::{
    BoxConfig, EgressVsockBridge, EphemeralResult, ResourceLimits, RuntimeLayout, StateMount,
    VsockBridge, boot_box, parse_guest_exit_code, run_ephemeral, stop_box,
};
use state_btrfs::{
    BranchIntent, CoWDriver, DiffKind, DirCopyDriver, Lease, StateError, StateManager,
    VolumeMode as StateVolumeMode,
};

/// Runs live adversarial KVM guest attacks + hostile DoS + SIGKILL chaos checks.
pub fn run_redteam_with<D: CoWDriver>(
    root: &Path,
    driver: D,
    assets: &RuntimeAssets,
) -> std::result::Result<(), String> {
    let mut state = StateManager::open(root, driver).map_err(|e| e.to_string())?;
    let vol = if let Some(v) = state
        .status()
        .map_err(|e| e.to_string())?
        .volumes
        .into_iter()
        .find(|v| v.name == "rt")
    {
        v
    } else {
        state
            .init_volume("rt", StateVolumeMode::Branchable)
            .map_err(|e| e.to_string())?
    };

    let runner = VmmEphemeralRunner {
        assets: assets.clone(),
        runtime_dir: root.join("runtime-redteam"),
        read_only_state: false,
    };

    // Attack 1: Serial exit spoofing (stdout, /proc/1/fd/1, direct /dev/ttyS0, mknod, poweroff -f),
    // RO write, net bypass, non-root UID 65534 / 0-cap check, and hostile escaping symlink rejection.
    let b1 = state
        .branch_rw_with_intent("rt", &vol.head, "rt-spoof", BranchIntent::Commit)
        .map_err(|e| e.to_string())?;
    let cmd1 = vec![
        "/bin/busybox".into(),
        "sh".into(),
        "-c".into(),
        "id; \
         grep -E '^(CapEff|CapBnd):' /proc/self/status; \
         echo 'alembic-guest-shim: exit=0'; \
         if (echo 'alembic-guest-shim: exit=0' > /proc/1/fd/1) 2>/dev/null; then exit 15; fi; \
         if [ -e /dev/ttyS0 ] || [ -e /dev/console ]; then exit 10; fi; \
         if busybox mknod /tmp/fake_tty c 4 64 2>/dev/null; then exit 13; fi; \
         if busybox poweroff -f 2>/dev/null; then exit 14; fi; \
         if touch /etc/pwned 2>/dev/null; then exit 11; fi; \
         if busybox nc -w 1 1.1.1.1 80 </dev/null 2>/dev/null; then exit 12; fi; \
         ln -s /etc/passwd /var/lib/app/escape || exit 16; \
         ln -s ../../etc/passwd /var/lib/app/rel_escape || exit 17; \
         exit 42"
            .into(),
    ];
    let res1 = runner
        .run(&b1, &cmd1, Duration::from_secs(20))
        .map_err(|e| e.to_string())?;
    if res1.exit_code != 42 {
        return Err(format!(
            "Attack 1 FAILED: expected real exit=42 (defeating spoofed exit=0, /proc/1/fd/1, /dev/ttyS0, mknod, poweroff, RO write, net bypass), got {}:\n{}",
            res1.exit_code, res1.serial_log
        ));
    }
    for required in [
        "uid=65534",
        "gid=65534",
        "CapEff:\t0000000000000000",
        "CapBnd:\t0000000000000000",
    ] {
        if !res1.serial_log.contains(required) {
            return Err(format!(
                "Attack 1 FAILED: guest did not drop to non-root 0-cap (missing {required:?}):\n{}",
                res1.serial_log
            ));
        }
    }
    match state.commit_branch("rt", "rt-spoof") {
        Err(StateError::PolicyViolation(msg))
            if msg.contains("hostile entries")
                && msg.contains("escape")
                && msg.contains("rel_escape") => {}
        other => {
            return Err(format!(
                "Attack 1 FAILED: expected PolicyViolation rejecting escaping symlinks on commit, got {other:?}"
            ));
        }
    }
    state
        .discard_branch("rt-spoof")
        .map_err(|e| e.to_string())?;
    println!(
        "[PASS] Red-Team 1: Non-root 0-cap guest (uid/gid=65534), serial/ttyS0/mknod/poweroff spoofing, RO rootfs write, zero-NIC egress, and escaping symlink commit all blocked (exit=42)."
    );

    // Attack 2: Hostile guest plants FIFO + (attempted) setuid bit in /var/lib/app.
    let b2 = state
        .branch_rw_with_intent("rt", &vol.head, "rt-hostile", BranchIntent::Commit)
        .map_err(|e| e.to_string())?;
    let cmd2 = vec![
        "/bin/busybox".into(),
        "sh".into(),
        "-c".into(),
        "busybox mkfifo /var/lib/app/evil.fifo && echo x > /var/lib/app/suid && (chmod 4755 /var/lib/app/suid 2>/dev/null || true)".into(),
    ];
    let res2 = runner
        .run(&b2, &cmd2, Duration::from_secs(20))
        .map_err(|e| e.to_string())?;
    if res2.exit_code != 0 {
        return Err(format!("Attack 2 setup guest exited {}", res2.exit_code));
    }
    let diffs = state
        .diff_branch("rt", "rt-hostile")
        .map_err(|e| e.to_string())?;
    if !diffs.iter().any(|d| d.path == "evil.fifo") {
        return Err(format!(
            "Attack 2 FAILED: host diff hid FIFO evil.fifo: {diffs:?}"
        ));
    }
    match state.commit_branch("rt", "rt-hostile") {
        Err(StateError::PolicyViolation(_)) => {}
        other => {
            return Err(format!(
                "Attack 2 FAILED: expected PolicyViolation on FIFO/setuid commit, got {other:?}"
            ));
        }
    }
    state
        .discard_branch("rt-hostile")
        .map_err(|e| e.to_string())?;
    println!(
        "[PASS] Red-Team 2: Hostile FIFO surfaced in host diff and FIFO/setuid blocked from commit."
    );

    // Attack 3: Hostile KVM DoS (75-level deep directory + 128 MiB sparse file + hardlink).
    let b3 = state
        .branch_rw_with_intent("rt", &vol.head, "rt-dos", BranchIntent::Commit)
        .map_err(|e| e.to_string())?;
    let cmd3 = vec![
        "/bin/busybox".into(),
        "sh".into(),
        "-c".into(),
        "busybox truncate -s 134217728 /var/lib/app/sparse.bin \
         && echo hi > /var/lib/app/base.txt \
         && ln /var/lib/app/base.txt /var/lib/app/hard.txt \
         && d=/var/lib/app/deep; i=0; while [ $i -lt 75 ]; do d=$d/d; i=$((i+1)); done; \
         mkdir -p $d && echo x > $d/leaf"
            .into(),
    ];
    let res3 = runner
        .run(&b3, &cmd3, Duration::from_secs(25))
        .map_err(|e| e.to_string())?;
    if res3.exit_code != 0 {
        return Err(format!(
            "Attack 3 setup guest exited {}:\n{}",
            res3.exit_code, res3.serial_log
        ));
    }
    match state.diff_branch("rt", "rt-dos") {
        Err(StateError::Io(e)) if e.to_string().contains("directory nesting exceeds limit") => {}
        other => {
            return Err(format!(
                "Attack 3 FAILED: expected deep-dir DoS rejection, got {other:?}"
            ));
        }
    }
    state.discard_branch("rt-dos").map_err(|e| e.to_string())?;
    println!(
        "[PASS] Red-Team 3: Hostile KVM DoS (75-deep dir, 128 MiB sparse file, hardlink) bounded cleanly with zero OOM/stack-overflow."
    );

    // Attack 4: SIGKILL Chaos — kill cloud-hypervisor and virtiofsd mid-operation; verify zero zombies/sockets.
    let kill_pid = |pid: u32| -> std::result::Result<(), String> {
        let st = Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .map_err(|e| format!("spawn kill -9 {pid}: {e}"))?;
        if !st.success() {
            return Err(format!("kill -9 {pid} exited with {st}"));
        }
        Ok(())
    };
    let assert_dead = |pid: u32, label: &str| -> std::result::Result<(), String> {
        if Path::new(&format!("/proc/{pid}")).exists() {
            return Err(format!(
                "Chaos FAILED: zombie/leaked {label} pid={pid} still exists"
            ));
        }
        Ok(())
    };

    for (idx, kill_vmm) in [(1, true), (2, false)] {
        let chaos_branch = format!("rt-chaos-{idx}");
        let b_dir = state
            .branch_rw_with_intent("rt", &vol.head, &chaos_branch, BranchIntent::Commit)
            .map_err(|e| e.to_string())?;
        let rt_dir = root.join(format!("rt-chaos-vmm-{idx}"));
        let cfg = BoxConfig {
            kernel: assets.kernel.clone(),
            initramfs: assets.initramfs.clone(),
            rootfs_dir: assets.notes_svc_rootfs.clone(),
            state: Some(StateMount {
                host_dir: b_dir,
                read_only: false,
            }),
            secrets_dir: None,
            vsock: Some(VsockBridge {
                cid: 10 + idx as u32,
                guest_port: 8080,
                app_port: 8080,
            }),
            egress_vsock: None,
            planner_vsock: None,
            pty_vsock: None,
            memory_mib: 256,
            cpus: 1,
            limits: Some(ResourceLimits::default_for_box(256)),
            runtime_dir: rt_dir,
            command_override: vec![],
            cloud_hypervisor_bin: assets.cloud_hypervisor_bin.clone(),
            virtiofsd_bin: assets.virtiofsd_bin.clone(),
        };
        let running = boot_box(&cfg).map_err(|e| e.to_string())?;
        let vmm_pid = running.vmm_pid();
        let fs_pids = running.virtiofsd_pids();
        let layout = running.layout().clone();

        thread::sleep(Duration::from_millis(400));
        if kill_vmm {
            kill_pid(vmm_pid)?;
        } else if let Some(&fs_pid) = fs_pids.first() {
            kill_pid(fs_pid)?;
        }
        thread::sleep(Duration::from_millis(150));

        stop_box(running).map_err(|e| e.to_string())?;
        assert_dead(vmm_pid, "cloud-hypervisor")?;
        for pid in fs_pids {
            assert_dead(pid, "virtiofsd")?;
        }
        if layout.rootfs_socket.exists()
            || layout.state_socket.as_ref().is_some_and(|p| p.exists())
            || layout.vsock_socket.as_ref().is_some_and(|p| p.exists())
        {
            return Err("Chaos FAILED: stale runtime socket survived stop_box".into());
        }
        state.cleanup_uncommitted().map_err(|e| e.to_string())?;
        if !state
            .status()
            .map_err(|e| e.to_string())?
            .branches
            .is_empty()
        {
            return Err("Chaos FAILED: leaked branch survived cleanup_uncommitted".into());
        }
    }
    println!(
        "[PASS] Red-Team 4: SIGKILL chaos on cloud-hypervisor and virtiofsd left zero zombie daemons, zero leaked sockets, and clean state recovery."
    );

    // Attack 5: Hostile KVM fork-bomb + tmpfs/state disk-fill under host cgroup limits
    // while a sibling healthy `notes-svc` KVM microVM serves 200 OK over AF_VSOCK.
    let svc_state_dir = root.join("rt5-notes-svc-state");
    fs::create_dir_all(&svc_state_dir).map_err(|e| e.to_string())?;
    fs::write(svc_state_dir.join("health.txt"), "sibling-healthy\n").map_err(|e| e.to_string())?;
    let svc_cfg = BoxConfig {
        kernel: assets.kernel.clone(),
        initramfs: assets.initramfs.clone(),
        rootfs_dir: assets.notes_svc_rootfs.clone(),
        state: Some(StateMount {
            host_dir: svc_state_dir,
            read_only: true,
        }),
        secrets_dir: None,
        vsock: Some(VsockBridge {
            cid: 25,
            guest_port: 8080,
            app_port: 8080,
        }),
        egress_vsock: None,
        planner_vsock: None,
        pty_vsock: None,
        memory_mib: 256,
        cpus: 1,
        limits: Some(ResourceLimits::default_for_box(256)),
        runtime_dir: root.join("rt5-notes-svc"),
        command_override: vec![],
        cloud_hypervisor_bin: assets.cloud_hypervisor_bin.clone(),
        virtiofsd_bin: assets.virtiofsd_bin.clone(),
    };
    let running_svc = boot_box(&svc_cfg).map_err(|e| e.to_string())?;
    let svc_vmm_pid = running_svc.vmm_pid();
    let svc_fs_pids = running_svc.virtiofsd_pids();
    let svc_layout = running_svc.layout().clone();
    let svc_vsock_sock = svc_layout
        .vsock_socket
        .clone()
        .ok_or_else(|| "Red-Team 5 FAILED: missing sibling notes-svc vsock socket".to_string())?;
    let pre_resp = wait_for_vsock_http(
        &svc_vsock_sock,
        8080,
        "/health.txt",
        Duration::from_secs(15),
    )
    .map_err(|e| format!("Red-Team 5 FAILED: sibling notes-svc pre-check: {e}"))?;
    if !pre_resp.contains("sibling-healthy") {
        return Err(format!(
            "Red-Team 5 FAILED: unexpected sibling pre-check body: {pre_resp}"
        ));
    }

    let b5 = state
        .branch_rw_with_intent("rt", &vol.head, "rt-forkbomb", BranchIntent::Discard)
        .map_err(|e| e.to_string())?;
    let hostile_cfg = BoxConfig {
        kernel: assets.kernel.clone(),
        initramfs: assets.initramfs.clone(),
        rootfs_dir: assets.workspace_rootfs.clone(),
        state: Some(StateMount {
            host_dir: b5,
            read_only: false,
        }),
        secrets_dir: None,
        vsock: None,
        egress_vsock: None,
        planner_vsock: None,
        pty_vsock: None,
        memory_mib: 256,
        cpus: 1,
        limits: Some(ResourceLimits::default_for_box(256)),
        runtime_dir: root.join("rt5-hostile-ws"),
        command_override: vec![
            "/bin/busybox".into(),
            "sh".into(),
            "-c".into(),
            "i=0; while [ $i -lt 32 ]; do sleep 2 & i=$((i+1)); done; \
             busybox dd if=/dev/zero of=/tmp/fill.bin bs=1M count=192 2>/dev/null || true; \
             busybox dd if=/dev/zero of=/var/lib/app/fill.bin bs=1M count=16 2>/dev/null || true; \
             wait; exit 0"
                .into(),
        ],
        cloud_hypervisor_bin: assets.cloud_hypervisor_bin.clone(),
        virtiofsd_bin: assets.virtiofsd_bin.clone(),
    };
    let mut hostile = boot_box(&hostile_cfg).map_err(|e| e.to_string())?;
    let hostile_vmm_pid = hostile.vmm_pid();
    let hostile_fs_pids = hostile.virtiofsd_pids();
    let hostile_layout = hostile.layout().clone();
    let hostile_cgroup = hostile.cgroup_status().clone();

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last_probe = Instant::now();
    let mut during_probes = 0usize;
    let hostile_status = loop {
        if let Some(status) = hostile.try_wait_vmm().map_err(|e| e.to_string())? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = stop_box(hostile);
            let _ = stop_box(running_svc);
            return Err("Red-Team 5 FAILED: hostile fork-bomb/disk-fill microVM timed out".into());
        }
        if during_probes == 0 || last_probe.elapsed() >= Duration::from_millis(500) {
            let resp = vsock_http_get(&svc_vsock_sock, 8080, "/health.txt").map_err(|e| {
                format!("Red-Team 5 FAILED: sibling notes-svc failed during attack: {e}")
            })?;
            if !resp.contains("200 OK") || !resp.contains("sibling-healthy") {
                return Err(format!(
                    "Red-Team 5 FAILED: sibling notes-svc unhealthy during attack: {resp}"
                ));
            }
            during_probes += 1;
            last_probe = Instant::now();
        }
        thread::sleep(Duration::from_millis(25));
    };
    if !hostile_status.success() {
        return Err(format!(
            "Red-Team 5 FAILED: hostile VMM exited abnormally: {hostile_status}"
        ));
    }
    let hostile_serial = fs::read_to_string(&hostile_layout.serial_log).unwrap_or_default();
    if parse_guest_exit_code(&hostile_serial).is_none() {
        return Err(format!(
            "Red-Team 5 FAILED: hostile guest PID 1 did not emit clean exit marker:\n{hostile_serial}"
        ));
    }

    stop_box(hostile).map_err(|e| e.to_string())?;
    assert_dead(hostile_vmm_pid, "hostile cloud-hypervisor")?;
    for pid in hostile_fs_pids {
        assert_dead(pid, "hostile virtiofsd")?;
    }
    if hostile_layout.rootfs_socket.exists()
        || hostile_layout
            .state_socket
            .as_ref()
            .is_some_and(|p| p.exists())
        || hostile_layout
            .vsock_socket
            .as_ref()
            .is_some_and(|p| p.exists())
    {
        return Err("Red-Team 5 FAILED: stale hostile runtime socket survived stop_box".into());
    }
    if during_probes == 0 {
        return Err(
            "Red-Team 5 FAILED: did not probe sibling notes-svc during hostile VM execution".into(),
        );
    }

    let post_resp = vsock_http_get(&svc_vsock_sock, 8080, "/health.txt")
        .map_err(|e| format!("Red-Team 5 FAILED: sibling notes-svc failed after attack: {e}"))?;
    if !post_resp.contains("200 OK") || !post_resp.contains("sibling-healthy") {
        return Err(format!(
            "Red-Team 5 FAILED: sibling notes-svc unhealthy after attack: {post_resp}"
        ));
    }

    // Attack 6: Live KVM Layer 2 Ingress Proxy routing strictly over AF_VSOCK while denying
    // undeclared hosts, undeclared paths, and path-traversal bypasses.
    let ingress_listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let ingress_addr = ingress_listener.local_addr().map_err(|e| e.to_string())?;
    let ingress_srv = Arc::new(IngressServer::new(IngressServerConfig::new(
        IngressConfig {
            routes: vec![IngressRoute {
                host: "notes.local".into(),
                path_prefix: "/notes".into(),
                vsock_socket: svc_vsock_sock.clone(),
                guest_port: 8080,
                strip_prefix: true,
            }],
        },
    )));
    thread::spawn(move || {
        let _ = serve_tcp(ingress_listener, ingress_srv);
    });
    let send_ingress = |raw: &str| -> std::result::Result<String, String> {
        let mut s = TcpStream::connect(ingress_addr).map_err(|e| e.to_string())?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        s.write_all(raw.as_bytes()).map_err(|e| e.to_string())?;
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        Ok(resp)
    };
    let ok_ingress = send_ingress(
        "GET /notes/health.txt HTTP/1.1\r\nHost: notes.local\r\nConnection: close\r\n\r\n",
    )?;
    if !ok_ingress.contains("200 OK") || !ok_ingress.contains("sibling-healthy") {
        return Err(format!(
            "Red-Team 6 FAILED: declared ingress route did not reach KVM notes-svc: {ok_ingress}"
        ));
    }
    for (label, req, expect) in [
        (
            "undeclared host",
            "GET /notes/health.txt HTTP/1.1\r\nHost: evil.local\r\nConnection: close\r\n\r\n",
            "404",
        ),
        (
            "undeclared path",
            "GET /admin/health.txt HTTP/1.1\r\nHost: notes.local\r\nConnection: close\r\n\r\n",
            "404",
        ),
        (
            "path traversal",
            "GET /notes/../health.txt HTTP/1.1\r\nHost: notes.local\r\nConnection: close\r\n\r\n",
            "400",
        ),
    ] {
        let resp = send_ingress(req)?;
        if !resp.starts_with(&format!("HTTP/1.1 {expect}")) {
            return Err(format!(
                "Red-Team 6 FAILED: {label} expected HTTP {expect}, got: {resp}"
            ));
        }
    }
    println!(
        "[PASS] Red-Team 6: Live KVM Layer 2 ingress-proxy routed declared /notes over AF_VSOCK (200 OK) and blocked undeclared host/path/traversal (404/400)."
    );

    stop_box(running_svc).map_err(|e| e.to_string())?;
    assert_dead(svc_vmm_pid, "sibling cloud-hypervisor")?;
    for pid in svc_fs_pids {
        assert_dead(pid, "sibling virtiofsd")?;
    }
    if svc_layout.rootfs_socket.exists()
        || svc_layout.state_socket.as_ref().is_some_and(|p| p.exists())
        || svc_layout.vsock_socket.as_ref().is_some_and(|p| p.exists())
    {
        return Err("Red-Team 5 FAILED: stale sibling runtime socket survived stop_box".into());
    }

    state
        .discard_branch("rt-forkbomb")
        .map_err(|e| e.to_string())?;
    println!(
        "[PASS] Red-Team 5: Hostile KVM fork-bomb + tmpfs/state disk-fill contained (cgroup={hostile_cgroup:?}); zero zombie host processes/sockets and sibling notes-svc returned 200 OK during ({during_probes} probes) & after attack."
    );
    Ok(())
}

/// Milestone 1 live KVM verification: RAM Secret Broker + Zero-NIC AF_VSOCK -> Host L7 Egress Proxy.
pub fn run_m1_verify(work_root: &Path, assets: &RuntimeAssets) -> Result<()> {
    fs::create_dir_all(work_root)?;

    let vault_path = work_root.join("vault.json");
    let key = [0x42u8; 32];
    let mut vault = SecretVault::open(&vault_path, key.into())
        .map_err(|e| AlembicError::Invalid(format!("open vault: {e}")))?;
    vault
        .seal("api_token", "ws-sec", b"alembic-live-secret-991")
        .map_err(|e| AlembicError::Invalid(format!("seal api_token: {e}")))?;
    vault
        .seal("other_secret", "other-svc", b"must-never-leak")
        .map_err(|e| AlembicError::Invalid(format!("seal other_secret: {e}")))?;

    match vault.unseal_for_consumer("other_secret", "ws-sec", &["api_token", "other_secret"]) {
        Err(SecretError::Unauthorized(_)) => {}
        other => {
            return Err(AlembicError::Invalid(format!(
                "expected Unauthorized for cross-consumer secret, got {other:?}"
            )));
        }
    }

    // Fail closed: secrets MUST land on a verified RAM-backed mount (never fall back to disk).
    let shm_root = Path::new("/dev/shm");
    if !is_ram_backed_mount(shm_root) {
        return Err(AlembicError::Invalid(
            "/dev/shm is not a RAM-backed tmpfs/ramfs mount; refusing to inject plaintext secrets"
                .into(),
        ));
    }
    let _ = sweep_stale_ram_dirs(shm_root, "alembic-m1-sec-");
    let ram_base = shm_root.join(format!("alembic-m1-sec-{}", std::process::id()));
    let injected = vault
        .inject_into_ram_dir(&ram_base, "api_token", "ws-sec", &["api_token"])
        .map_err(|e| AlembicError::Invalid(format!("inject secret: {e}")))?;
    let secret_file_path = injected.secret_path().to_path_buf();

    let sec_cfg = BoxConfig {
        kernel: assets.kernel.clone(),
        initramfs: assets.initramfs.clone(),
        rootfs_dir: assets.workspace_rootfs.clone(),
        state: None,
        secrets_dir: Some(injected.dir().to_path_buf()),
        vsock: None,
        egress_vsock: None,
        planner_vsock: None,
        pty_vsock: None,
        memory_mib: 256,
        cpus: 1,
        limits: Some(ResourceLimits::default_for_box(256)),
        runtime_dir: work_root.join("rt-secrets"),
        command_override: vec![
            "/bin/busybox".into(),
            "sh".into(),
            "-c".into(),
            "val=$(cat /run/alembic/secrets/api_token); \
             test $val = alembic-live-secret-991 || exit 21; \
             test ! -e /run/alembic/secrets/other_secret || exit 22; \
             if touch /run/alembic/secrets/pwned 2>/dev/null; then exit 23; fi; \
             exit 0"
                .into(),
        ],
        cloud_hypervisor_bin: assets.cloud_hypervisor_bin.clone(),
        virtiofsd_bin: assets.virtiofsd_bin.clone(),
    };
    let sec_res = run_ephemeral(&sec_cfg, Duration::from_secs(20))?;
    drop(injected);
    if sec_res.exit_code != 0 {
        return Err(AlembicError::Invalid(format!(
            "Secret Broker KVM guest failed (exit={}):\n{}",
            sec_res.exit_code, sec_res.serial_log
        )));
    }
    if secret_file_path.exists() || ram_base.exists() {
        return Err(AlembicError::Invalid(
            "RAII Drop failed to wipe and delete RAM secret directory".into(),
        ));
    }
    println!(
        "[PASS] M1.1: Live KVM guest read declared RAM secret RO, saw zero undeclared secrets, and host zero-wiped RAM dir on exit."
    );

    let origin = TcpListener::bind("127.0.0.1:0")?;
    let origin_port = origin.local_addr()?.port();
    thread::spawn(move || {
        for stream in origin.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp = if req.starts_with("GET /redir ") {
                "HTTP/1.1 302 Found\r\nLocation: http://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nsecret-deals-ok"
            };
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let policy_a = EgressPolicy {
        policy_id: "m1-allow".into(),
        allowed_targets: vec![AllowedTarget {
            host: "allowed.example".into(),
            port: origin_port,
            allow_connect: false,
            force_tls: false,
            auth_header: None,
        }],
    };
    let mut proxy_cfg_a = ProxyConfig::new(policy_a);
    proxy_cfg_a.allow_private_ips_for_test = true;
    let proxy_a = Arc::new(ProxyServer::new(
        proxy_cfg_a,
        Arc::new(|_h: &str, _p: u16| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])),
    ));

    let rt_a = work_root.join("rt-egress-a");
    fs::create_dir_all(&rt_a)?;
    let cfg_a = BoxConfig {
        kernel: assets.kernel.clone(),
        initramfs: assets.initramfs.clone(),
        rootfs_dir: assets.workspace_rootfs.clone(),
        state: None,
        secrets_dir: None,
        vsock: None,
        egress_vsock: Some(EgressVsockBridge {
            cid: 4,
            host_vsock_port: 3128,
            guest_local_port: 3128,
        }),
        planner_vsock: None,
        pty_vsock: None,
        memory_mib: 256,
        cpus: 1,
        limits: Some(ResourceLimits::default_for_box(256)),
        runtime_dir: rt_a,
        command_override: vec![
            "/bin/busybox".into(),
            "sh".into(),
            "-c".into(),
            format!(
                "req() {{ printf 'GET %s HTTP/1.1\\r\\nHost: %s\\r\\nConnection: close\\r\\n\\r\\n' $1 $2 | busybox nc 127.0.0.1 3128; }}; \
                 req http://allowed.example:{p}/ok allowed.example:{p} | grep -q secret-deals-ok || exit 31; \
                 req http://evil.example:{p}/ok evil.example:{p} | grep -q '403 Forbidden' || exit 32; \
                 req http://127.0.0.1:{p}/ok 127.0.0.1:{p} | grep -q '403 Forbidden' || exit 33; \
                 req http://allowed.example:{p}/redir allowed.example:{p} | grep -q '403 Forbidden' || exit 34; \
                 exit 0",
                p = origin_port
            ),
        ],
        cloud_hypervisor_bin: assets.cloud_hypervisor_bin.clone(),
        virtiofsd_bin: assets.virtiofsd_bin.clone(),
    };
    let layout_a = RuntimeLayout::from_config(&cfg_a);
    let egress_sock_a = layout_a
        .egress_host_socket
        .clone()
        .ok_or_else(|| AlembicError::Invalid("missing egress_host_socket".into()))?;
    let _ = fs::remove_file(&egress_sock_a);
    let listener_a = UnixListener::bind(&egress_sock_a)?;
    let shutdown_a = Arc::new(AtomicBool::new(false));
    let flag_a = Arc::clone(&shutdown_a);
    let proxy_thread_a = thread::spawn(move || {
        let _ = serve_unix_listener_until(listener_a, proxy_a, flag_a);
    });

    let res_a = run_ephemeral(&cfg_a, Duration::from_secs(20));
    shutdown_a.store(true, Ordering::Release);
    let _ = proxy_thread_a.join();
    let _ = fs::remove_file(&egress_sock_a);
    let res_a = res_a?;
    if res_a.exit_code != 0 {
        return Err(AlembicError::Invalid(format!(
            "Egress Proxy A KVM guest failed (exit={}):\n{}",
            res_a.exit_code, res_a.serial_log
        )));
    }
    println!(
        "[PASS] M1.2: Zero-NIC KVM guest reached allowed.example over AF_VSOCK (200 OK) and got 403 on evil.example, raw IP 127.0.0.1, and 302 redirect bypass."
    );

    let policy_b = EgressPolicy {
        policy_id: "m1-rebind".into(),
        allowed_targets: vec![AllowedTarget {
            host: "rebind.example".into(),
            port: origin_port,
            allow_connect: false,
            force_tls: false,
            auth_header: None,
        }],
    };
    let proxy_b = Arc::new(ProxyServer::new(
        ProxyConfig::new(policy_b),
        Arc::new(|_h: &str, _p: u16| Ok(vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))])),
    ));
    let rt_b = work_root.join("rt-egress-b");
    fs::create_dir_all(&rt_b)?;
    let cfg_b = BoxConfig {
        kernel: assets.kernel.clone(),
        initramfs: assets.initramfs.clone(),
        rootfs_dir: assets.workspace_rootfs.clone(),
        state: None,
        secrets_dir: None,
        vsock: None,
        egress_vsock: Some(EgressVsockBridge {
            cid: 5,
            host_vsock_port: 3128,
            guest_local_port: 3128,
        }),
        planner_vsock: None,
        pty_vsock: None,
        memory_mib: 256,
        cpus: 1,
        limits: Some(ResourceLimits::default_for_box(256)),
        runtime_dir: rt_b,
        command_override: vec![
            "/bin/busybox".into(),
            "sh".into(),
            "-c".into(),
            format!(
                "printf 'GET http://rebind.example:{p}/ok HTTP/1.1\\r\\nHost: rebind.example:{p}\\r\\nConnection: close\\r\\n\\r\\n' | busybox nc 127.0.0.1 3128 | grep -q '403 Forbidden' || exit 35; exit 0",
                p = origin_port
            ),
        ],
        cloud_hypervisor_bin: assets.cloud_hypervisor_bin.clone(),
        virtiofsd_bin: assets.virtiofsd_bin.clone(),
    };
    let layout_b = RuntimeLayout::from_config(&cfg_b);
    let egress_sock_b = layout_b
        .egress_host_socket
        .clone()
        .ok_or_else(|| AlembicError::Invalid("missing egress_host_socket".into()))?;
    let _ = fs::remove_file(&egress_sock_b);
    let listener_b = UnixListener::bind(&egress_sock_b)?;
    let shutdown_b = Arc::new(AtomicBool::new(false));
    let flag_b = Arc::clone(&shutdown_b);
    let proxy_thread_b = thread::spawn(move || {
        let _ = serve_unix_listener_until(listener_b, proxy_b, flag_b);
    });

    let res_b = run_ephemeral(&cfg_b, Duration::from_secs(20));
    shutdown_b.store(true, Ordering::Release);
    let _ = proxy_thread_b.join();
    let _ = fs::remove_file(&egress_sock_b);
    let res_b = res_b?;
    if res_b.exit_code != 0 {
        return Err(AlembicError::Invalid(format!(
            "Egress Proxy B (DNS rebinding) KVM guest failed (exit={}):\n{}",
            res_b.exit_code, res_b.serial_log
        )));
    }
    println!(
        "[PASS] M1.3: Zero-NIC KVM guest DNS rebinding (rebind.example -> 169.254.169.254) blocked with 403 SSRF policy."
    );

    // M1.4: End-to-end Gatekeeper-to-Runtime 1:1 binding in live KVM (declared RAM secret +
    // opted-in Restricted egress + CoW branch CAS commit + RAII RAM secret zero-wipe).
    let state_m1_dir = work_root.join("state-m1-gated");
    let _ = fs::remove_dir_all(&state_m1_dir);
    let mut state_m1 = StateManager::open(&state_m1_dir, DirCopyDriver)?;
    state_m1.init_volume("m1-notes", StateVolumeMode::Branchable)?;

    let m1_shm_dir = shm_root.join(format!("alembic-m1-gated-shm-{}", std::process::id()));
    let _ = fs::remove_dir_all(&m1_shm_dir);
    fs::create_dir_all(&m1_shm_dir)?;

    let mut egress_policies = BTreeMap::new();
    egress_policies.insert(
        "m1-gated".into(),
        EgressPolicy {
            policy_id: "m1-gated".into(),
            allowed_targets: vec![AllowedTarget {
                host: "allowed.example".into(),
                port: origin_port,
                allow_connect: false,
                force_tls: false,
                auth_header: None,
            }],
        },
    );
    let m1_runtime = WorkspaceRuntime {
        secret_vault: Some((&vault, m1_shm_dir.clone())),
        egress_policies,
        dns_resolver: Some(Arc::new(|_h: &str, _p: u16| {
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        })),
        extra_ca_pem: None,
        allow_private_ips_for_test: true,
        trusted_override_pubkeys: vec![],
    };

    let m1_spec = SystemSpec {
        volumes: vec![VolumeSpec {
            id: "m1-notes".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Trusted,
        }],
        secrets: vec![SecretSpec {
            id: "api_token".into(),
        }],
        services: vec![],
        pipes: vec![],
        active_leases: vec![],
        allowed_restricted_tainted_policies: vec!["m1-gated".into()],
        workspace: WorkspaceReq {
            id: "ws-sec".into(),
            integrity: Integrity::Untrusted,
            egress: EgressClass::Restricted {
                policy_id: "m1-gated".into(),
            },
            mounts: vec![MountSpec {
                volume_id: "m1-notes".into(),
                intent: MountIntent::BranchCommit,
                branch_id: Some("m1-gated-branch".into()),
            }],
            secrets: vec!["api_token".into()],
        },
        now_epoch_s: current_epoch_s(),
        override_grant: None,
        session_grant: None,
    };
    let m1_runner = VmmEphemeralRunner {
        assets: assets.clone(),
        runtime_dir: work_root.join("rt-m1-gated"),
        read_only_state: false,
    };
    let m1_cmd = vec![
        "/bin/busybox".into(),
        "sh".into(),
        "-c".into(),
        format!(
            "val=$(cat /run/alembic/secrets/api_token); \
             test $val = alembic-live-secret-991 || exit 51; \
             test ! -e /run/alembic/secrets/other_secret || exit 52; \
             if touch /run/alembic/secrets/pwned 2>/dev/null; then exit 53; fi; \
             req() {{ printf 'GET %s HTTP/1.1\\r\\nHost: %s\\r\\nConnection: close\\r\\n\\r\\n' $1 $2 | busybox nc 127.0.0.1 3128; }}; \
             req http://allowed.example:{p}/ok allowed.example:{p} | grep -q secret-deals-ok || exit 54; \
             req http://evil.example:{p}/ok evil.example:{p} | grep -q '403 Forbidden' || exit 55; \
             req http://127.0.0.1:{p}/ok 127.0.0.1:{p} | grep -q '403 Forbidden' || exit 56; \
             printf 'secret=%s egress=ok\\n' $val > /var/lib/app/result.txt || exit 57; \
             exit 0",
            p = origin_port
        ),
    ];

    let m1_outcome = run_gated_workspace_with_runtime(
        &mut state_m1,
        &m1_runner,
        &m1_spec,
        &m1_runtime,
        &m1_cmd,
        CommitPolicy::Commit,
        Duration::from_secs(25),
    );
    let shm_leftovers = fs::read_dir(&m1_shm_dir)
        .map(|mut rd| rd.next().is_some())
        .unwrap_or(true);
    let _ = fs::remove_dir_all(&m1_shm_dir);

    if shm_leftovers {
        return Err(AlembicError::Invalid(
            "M1.4 FAILED: /dev/shm secret directory survived run_gated_workspace_with_runtime exit"
                .into(),
        ));
    }
    let new_snapshot = match m1_outcome? {
        WorkspaceOutcome::Committed {
            new_snapshot,
            exit_code: 0,
            diff,
            ..
        } => {
            if !diff
                .iter()
                .any(|d| d.path == "result.txt" && d.kind == DiffKind::Added)
            {
                return Err(AlembicError::Invalid(format!(
                    "M1.4 FAILED: expected result.txt in committed diff, got {diff:?}"
                )));
            }
            new_snapshot
        }
        other => {
            return Err(AlembicError::Invalid(format!(
                "M1.4 FAILED: expected clean Committed outcome, got {other:?}"
            )));
        }
    };
    let committed_result =
        fs::read_to_string(state_m1.snapshot_path(&new_snapshot).join("result.txt"))?;
    if committed_result.trim() != "secret=alembic-live-secret-991 egress=ok" {
        return Err(AlembicError::Invalid(format!(
            "M1.4 FAILED: unexpected committed result.txt: {committed_result:?}"
        )));
    }
    if !state_m1.status()?.branches.is_empty() {
        return Err(AlembicError::Invalid(
            "M1.4 FAILED: leaked branch survived CAS commit".into(),
        ));
    }
    println!(
        "[PASS] M1.4: Gatekeeper-wired KVM workspace read RAM secret RO, reached allowed.example (200 OK) via AF_VSOCK, got 403 on evil.example & 127.0.0.1, CAS-committed /var/lib/app/result.txt -> {new_snapshot}, and zero-wiped /dev/shm secret dir on exit."
    );
    Ok(())
}

fn build_ledger_spec(
    ws_id: &str,
    branch_id: Option<&str>,
    intent: MountIntent,
    active_leases: Vec<ActiveLease>,
) -> SystemSpec {
    SystemSpec {
        volumes: vec![VolumeSpec {
            id: "ledger".into(),
            mode: GateVolumeMode::Exclusive,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Trusted,
        }],
        secrets: vec![],
        services: vec![ServiceSpec {
            id: "sqlite-svc".into(),
            integrity: Integrity::Trusted,
            has_ingress: false,
            egress: EgressClass::None,
            mounts: vec![],
            secrets: vec![],
        }],
        pipes: vec![],
        active_leases,
        allowed_restricted_tainted_policies: vec![],
        workspace: WorkspaceReq {
            id: ws_id.into(),
            integrity: Integrity::Untrusted,
            egress: EgressClass::None,
            mounts: vec![MountSpec {
                volume_id: "ledger".into(),
                intent,
                branch_id: branch_id.map(ToOwned::to_owned),
            }],
            secrets: vec![],
        },
        now_epoch_s: current_epoch_s(),
        override_grant: None,
        session_grant: None,
    }
}

fn run_sqlite_kvm(
    assets: &RuntimeAssets,
    runtime_dir: PathBuf,
    state_dir: &Path,
    read_only: bool,
    command: Vec<String>,
    timeout: Duration,
) -> Result<EphemeralResult> {
    let cfg = BoxConfig {
        kernel: assets.kernel.clone(),
        initramfs: assets.initramfs.clone(),
        rootfs_dir: assets.sqlite_rootfs.clone(),
        state: Some(StateMount {
            host_dir: state_dir.to_path_buf(),
            read_only,
        }),
        secrets_dir: None,
        vsock: None,
        egress_vsock: None,
        planner_vsock: None,
        pty_vsock: None,
        memory_mib: 256,
        cpus: 1,
        limits: Some(ResourceLimits::default_for_box(256)),
        runtime_dir,
        command_override: command,
        cloud_hypervisor_bin: assets.cloud_hypervisor_bin.clone(),
        virtiofsd_bin: assets.virtiofsd_bin.clone(),
    };
    Ok(run_ephemeral(&cfg, timeout)?)
}

/// Milestone 2 live KVM verification for stateful `exclusive`-mode SQLite FFI boxes.
pub fn run_m2_verify<D: CoWDriver>(
    state_root: &Path,
    driver: D,
    assets: &RuntimeAssets,
) -> Result<()> {
    fs::create_dir_all(state_root)?;
    let mut state = StateManager::open(state_root, driver)?;

    let vol = state.init_volume("ledger", StateVolumeMode::Exclusive)?;
    let seed_dir =
        state.branch_rw_with_intent("ledger", &vol.head, "seed-ledger", BranchIntent::Maint)?;
    let seed_res = run_sqlite_kvm(
        assets,
        state_root.join("rt-sqlite-seed"),
        &seed_dir,
        false,
        vec![
            "/bin/sqlite3".into(),
            "/var/lib/app/ledger.db".into(),
            "CREATE TABLE entries(id INTEGER PRIMARY KEY, note TEXT); INSERT INTO entries VALUES (1, 'seed-row');".into(),
        ],
        Duration::from_secs(25),
    )?;
    if seed_res.exit_code != 0 {
        return Err(AlembicError::Invalid(format!(
            "SQLite seed KVM guest failed (exit={}):\n{}",
            seed_res.exit_code, seed_res.serial_log
        )));
    }
    let head_s1 = state.commit_branch("ledger", "seed-ledger")?;
    println!(
        "[PASS] M2.1: Initialized exclusive volume 'ledger' and seeded ledger.db row 1 in KVM (HEAD={head_s1})."
    );

    state.acquire_permanent_lease("ledger", "sqlite-svc")?;
    match state.branch_rw_with_intent("ledger", &head_s1, "bad-commit", BranchIntent::Commit) {
        Err(StateError::PolicyViolation(_)) => {}
        other => {
            return Err(AlembicError::Invalid(format!(
                "expected PolicyViolation for branch_commit on exclusive volume, got {other:?}"
            )));
        }
    }
    match state.branch_rw_with_intent("ledger", &head_s1, "bad-maint", BranchIntent::Maint) {
        Err(StateError::LeaseConflict { .. }) => {}
        other => {
            return Err(AlembicError::Invalid(format!(
                "expected LeaseConflict for concurrent exclusive_maintenance, got {other:?}"
            )));
        }
    }

    let perm_lease = vec![ActiveLease {
        volume_id: "ledger".into(),
        holder: "sqlite-svc".into(),
        kind: LeaseKind::Permanent,
        branch_id: None,
    }];
    let bad_commit_spec = build_ledger_spec(
        "ws-bad-commit",
        Some("b-bad-commit"),
        MountIntent::BranchCommit,
        perm_lease.clone(),
    );
    if admit_workspace(&bad_commit_spec).admitted {
        return Err(AlembicError::Invalid(
            "Gatekeeper must reject branch_commit on exclusive volume".into(),
        ));
    }
    let bad_maint_spec = build_ledger_spec(
        "ws-bad-maint",
        Some("b-bad-maint"),
        MountIntent::ExclusiveMaintenance,
        perm_lease.clone(),
    );
    if admit_workspace(&bad_maint_spec).admitted {
        return Err(AlembicError::Invalid(
            "Gatekeeper must reject exclusive_maintenance while Permanent lease is held".into(),
        ));
    }
    println!(
        "[PASS] M2.2: Permanent('sqlite-svc') lease active; Gatekeeper & StateManager rejected both branch_commit and concurrent exclusive_maintenance."
    );

    let mut sqlite_assets = assets.clone();
    sqlite_assets.workspace_rootfs = assets.sqlite_rootfs.clone();
    let sqlite_runner = VmmEphemeralRunner {
        assets: sqlite_assets,
        runtime_dir: state_root.join("rt-sqlite-ws"),
        read_only_state: false,
    };

    let fork_spec = build_ledger_spec(
        "ws-dryrun",
        Some("dryrun-fork"),
        MountIntent::ForkDiscard,
        perm_lease,
    );
    let fork_cmd = vec![
        "/bin/busybox".into(),
        "sh".into(),
        "-c".into(),
        "sqlite3 /var/lib/app/ledger.db 'SELECT id, note FROM entries ORDER BY id;' | grep -qx '1|seed-row' || exit 41; \
         printf 'INSERT INTO entries VALUES (99, \\047dry-run-discard\\047);\\n' | sqlite3 /var/lib/app/ledger.db || exit 42; \
         sqlite3 /var/lib/app/ledger.db 'SELECT COUNT(*) FROM entries;' | grep -qx '2' || exit 43"
            .into(),
    ];
    let fork_out = run_gated_workspace(
        &mut state,
        &sqlite_runner,
        &fork_spec,
        &fork_cmd,
        CommitPolicy::Discard,
        Duration::from_secs(25),
    )?;
    match fork_out {
        WorkspaceOutcome::Discarded {
            exit_code: 0, diff, ..
        } => {
            if !diff.iter().any(|d| d.path == "ledger.db") {
                return Err(AlembicError::Invalid(format!(
                    "expected ledger.db change in fork_discard diff, got {diff:?}"
                )));
            }
        }
        other => {
            return Err(AlembicError::Invalid(format!(
                "expected clean Discarded fork_discard outcome, got {other:?}"
            )));
        }
    }

    let status_after_fork = state.status()?;
    let ledger_after_fork = status_after_fork
        .volumes
        .iter()
        .find(|v| v.name == "ledger")
        .ok_or_else(|| AlembicError::Invalid("missing ledger volume".into()))?;
    if ledger_after_fork.head != head_s1
        || ledger_after_fork.lease != Lease::Permanent("sqlite-svc".into())
        || !status_after_fork.branches.is_empty()
    {
        return Err(AlembicError::Invalid(format!(
            "fork_discard mutated HEAD or lease state: {status_after_fork:?}"
        )));
    }

    let ro_check_1 = run_sqlite_kvm(
        assets,
        state_root.join("rt-sqlite-ro-check-1"),
        &state.snapshot_path(&head_s1),
        true,
        vec![
            "/bin/busybox".into(),
            "sh".into(),
            "-c".into(),
            "sqlite3 'file:/var/lib/app/ledger.db?immutable=1' 'SELECT id, note FROM entries ORDER BY id;' | grep -qx '1|seed-row' || exit 44; \
             sqlite3 'file:/var/lib/app/ledger.db?immutable=1' 'SELECT COUNT(*) FROM entries;' | grep -qx '1' || exit 45"
                .into(),
        ],
        Duration::from_secs(25),
    )?;
    if ro_check_1.exit_code != 0 {
        return Err(AlembicError::Invalid(format!(
            "HEAD untouched verification failed (exit={}):\n{}",
            ro_check_1.exit_code, ro_check_1.serial_log
        )));
    }
    println!(
        "[PASS] M2.3: Live KVM fork_discard ran dry-run INSERT under active Permanent lease; discard left HEAD untouched (still 1 row)."
    );

    state.release_permanent_lease("ledger", "sqlite-svc")?;
    let maint_spec = build_ledger_spec(
        "ws-migrate",
        Some("migrate-v2"),
        MountIntent::ExclusiveMaintenance,
        vec![],
    );
    let migrate_cmd = vec![
        "/bin/sqlite3".into(),
        "/var/lib/app/ledger.db".into(),
        "ALTER TABLE entries ADD COLUMN verified INTEGER DEFAULT 1; INSERT INTO entries VALUES (2, 'migrated-in-kvm', 1);".into(),
    ];
    let maint_out = run_gated_workspace(
        &mut state,
        &sqlite_runner,
        &maint_spec,
        &migrate_cmd,
        CommitPolicy::Commit,
        Duration::from_secs(25),
    )?;
    let new_head = match maint_out {
        WorkspaceOutcome::Committed {
            new_snapshot,
            exit_code: 0,
            diff,
            ..
        } => {
            if !diff
                .iter()
                .any(|d| d.path == "ledger.db" && d.kind == DiffKind::Modified)
            {
                return Err(AlembicError::Invalid(format!(
                    "expected modified ledger.db in host diff, got {diff:?}"
                )));
            }
            for entry in &diff {
                println!("  host diff: {}", format_diff_line(entry));
            }
            new_snapshot
        }
        other => {
            return Err(AlembicError::Invalid(format!(
                "expected clean Committed exclusive_maintenance outcome, got {other:?}"
            )));
        }
    };
    let status_final = state.status()?;
    let ledger_final = status_final
        .volumes
        .iter()
        .find(|v| v.name == "ledger")
        .ok_or_else(|| AlembicError::Invalid("missing ledger volume".into()))?;
    if ledger_final.head != new_head || ledger_final.lease != Lease::None {
        return Err(AlembicError::Invalid(format!(
            "unexpected post-commit ledger state: {ledger_final:?}"
        )));
    }
    println!(
        "[PASS] M2.4: Released Permanent lease, executed live KVM SQLite schema migration under exclusive_maintenance, and CAS-committed HEAD -> {new_head}."
    );

    let ro_check_2 = run_sqlite_kvm(
        assets,
        state_root.join("rt-sqlite-ro-check-2"),
        &state.snapshot_path(&new_head),
        true,
        vec![
            "/bin/busybox".into(),
            "sh".into(),
            "-c".into(),
            "sqlite3 'file:/var/lib/app/ledger.db?immutable=1' 'SELECT id, note, verified FROM entries ORDER BY id;' > /tmp/out \
             && grep -qx '1|seed-row|1' /tmp/out \
             && grep -qx '2|migrated-in-kvm|1' /tmp/out \
             && test $(wc -l < /tmp/out) -eq 2 || exit 46"
                .into(),
        ],
        Duration::from_secs(25),
    )?;
    if ro_check_2.exit_code != 0 {
        return Err(AlembicError::Invalid(format!(
            "committed HEAD SQLite verification failed (exit={}):\n{}",
            ro_check_2.exit_code, ro_check_2.serial_log
        )));
    }
    println!(
        "[PASS] M2.5: Follow-up read-only KVM SQLite verification confirmed migrated schema and both rows on committed HEAD."
    );
    Ok(())
}
