//! Live KVM verification for the isolated upstream OCI Fetcher Box.
//!
//! 1. Publishes a standards-compliant OCI v2 image containing static musl `/bin/busybox` +
//!    `/etc/app-msg` to an in-process OCI registry (zero internet, zero Alembic-maintained nixpkgs).
//! 2. Verifies Gatekeeper rejects fetching into a `Sensitive` volume before launch.
//! 3. Runs `FetcherBoxHost::fetch_oci_via_microvm` over `AF_VSOCK` -> host `egress-proxy`
//!    (allowlisting ONLY `registry.oci.example:<port>`), pulls + SHA-256 verifies + unpacks the
//!    OCI tar inside the zero-NIC Fetcher Box, checks zero hostile entries, and CAS-commits the RO
//!    OCI rootfs snapshot.
//! 4. Launches that sealed RO OCI rootfs in a SECOND zero-NIC KVM microVM (`guest-initramfs`,
//!    `uid=65534`, 0 capabilities) and verifies the OCI `Entrypoint`/`Cmd` runs cleanly.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use alembic::RuntimeAssets;
use alembic_egress_proxy::DnsResolver;
use alembic_gatekeeper::{
    HostPolicy, Integrity, Sensitivity, VolumeMode as GateVolumeMode, VolumeSpec,
};
use alembic_oci_fetcher::test_registry::{OCI_LAYER_TAR_MEDIA_TYPE, TestRegistry};
use alembic_oci_fetcher::{
    FetcherBoxHost, OciContainerConfig, OciError, OciImageConfig, TarEntry, TarEntryKind,
    VmmFetcherRunner, write_ustar_archive,
};
use alembic_vmm::{BoxConfig, ResourceLimits, run_ephemeral};
use state_btrfs::{CoWDriver, StateManager, VolumeMode as StateVolumeMode};

struct StaticHostResolver {
    allowed_host: String,
    ip: IpAddr,
}

impl DnsResolver for StaticHostResolver {
    fn resolve(&self, host: &str, _port: u16) -> io::Result<Vec<IpAddr>> {
        if host.eq_ignore_ascii_case(&self.allowed_host) {
            Ok(vec![self.ip])
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unexpected DNS lookup for {host}"),
            ))
        }
    }
}

pub fn run_oci_verify<D: CoWDriver>(
    root: &Path,
    driver: D,
    assets: &RuntimeAssets,
    fetcher_rootfs: &Path,
    static_busybox: &Path,
) -> Result<(), String> {
    let busybox_bytes = fs::read(static_busybox)
        .map_err(|e| format!("read static busybox {}: {e}", static_busybox.display()))?;

    // 1. Build a real upstream-style OCI tar layer containing static /bin/busybox + /etc/app-msg.
    let layer_tar = write_ustar_archive(&[
        TarEntry {
            path: "bin".into(),
            mode: 0o755,
            kind: TarEntryKind::Dir,
        },
        TarEntry {
            path: "bin/busybox".into(),
            mode: 0o755,
            kind: TarEntryKind::File(busybox_bytes),
        },
        TarEntry {
            path: "etc".into(),
            mode: 0o755,
            kind: TarEntryKind::Dir,
        },
        TarEntry {
            path: "etc/app-msg".into(),
            mode: 0o644,
            kind: TarEntryKind::File(b"hello-from-upstream-oci-microvm\n".to_vec()),
        },
    ])
    .map_err(|e| format!("build OCI tar layer: {e}"))?;

    let config = OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["/bin/busybox".into(), "sh".into(), "-c".into()]),
            cmd: Some(vec![
                "/bin/busybox id && /bin/busybox grep -E '^(CapEff|CapBnd):' /proc/self/status && /bin/busybox cat /etc/app-msg".into(),
            ]),
            env: None,
            working_dir: None,
        }),
    };

    let registry = TestRegistry::start().map_err(|e| format!("start TestRegistry: {e}"))?;
    let published = registry
        .publish_image(
            "upstream/hello",
            "v1",
            &config,
            &[(OCI_LAYER_TAR_MEDIA_TYPE, layer_tar)],
        )
        .map_err(|e| format!("publish OCI test image: {e}"))?;
    let image_ref = registry.image_ref("registry.oci.example", "upstream/hello", "v1");

    let state_root = root.join("state");
    let runtime_root = root.join("runtime");
    fs::create_dir_all(&runtime_root).map_err(|e| format!("mkdir runtime: {e}"))?;

    let mut state =
        StateManager::open(&state_root, driver).map_err(|e| format!("open StateManager: {e}"))?;
    state
        .init_volume("oci-cache", StateVolumeMode::Branchable)
        .map_err(|e| format!("init oci-cache volume: {e}"))?;
    state
        .init_volume("private-vault", StateVolumeMode::Branchable)
        .map_err(|e| format!("init private-vault volume: {e}"))?;

    let mut policy = HostPolicy::default();
    policy
        .upsert_volume(VolumeSpec {
            id: "oci-cache".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Untrusted,
        })
        .map_err(|e| format!("upsert oci-cache policy: {e}"))?;
    policy
        .upsert_volume(VolumeSpec {
            id: "private-vault".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Trusted,
        })
        .map_err(|e| format!("upsert private-vault policy: {e}"))?;

    let host = FetcherBoxHost {
        dns_resolver: Some(Arc::new(StaticHostResolver {
            allowed_host: "registry.oci.example".into(),
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        })),
        allow_private_ips_for_test: true,
        timeout: Duration::from_secs(60),
        trusted_override_pubkeys: Vec::new(),
        extra_egress_targets: Vec::new(),
        extra_ca_pem: None,
    };

    let runner = VmmFetcherRunner {
        kernel: assets.kernel.clone(),
        initramfs: assets.initramfs.clone(),
        fetcher_rootfs: fetcher_rootfs.to_path_buf(),
        runtime_dir: runtime_root.clone(),
        cloud_hypervisor_bin: assets.cloud_hypervisor_bin.clone(),
        virtiofsd_bin: assets.virtiofsd_bin.clone(),
        memory_mib: 256,
        cpus: 1,
        cgroup_strict: false,
        shutdown: None,
    };

    // 2. Red-Team: Gatekeeper must deny Fetcher Box targeting a Sensitive volume before launch.
    match host.fetch_oci_via_microvm(
        &mut state,
        &runner,
        &alembic_oci_fetcher::FetchMicrovmReq {
            host_policy: &policy,
            image_ref: &image_ref,
            cache_volume: "private-vault",
            branch_id: "fetch-denied",
            policy_id: "oci-registry",
        },
    ) {
        Err(OciError::PolicyDenied(_)) => {}
        other => {
            return Err(format!(
                "expected Gatekeeper PolicyDenied on Sensitive volume, got {other:?}"
            ));
        }
    }

    // 3. Live KVM Fetcher Box: pull, SHA-256 verify, unpack, seal RO snapshot.
    let fetched = host
        .fetch_oci_via_microvm(
            &mut state,
            &runner,
            &alembic_oci_fetcher::FetchMicrovmReq {
                host_policy: &policy,
                image_ref: &image_ref,
                cache_volume: "oci-cache",
                branch_id: "fetch-hello-v1",
                policy_id: "oci-registry",
            },
        )
        .map_err(|e| format!("fetch_oci_via_microvm failed: {e}"))?;

    if fetched.meta.manifest_sha256 != published.manifest_sha256 {
        return Err(format!(
            "manifest sha256 mismatch: expected {}, got {}",
            published.manifest_sha256, fetched.meta.manifest_sha256
        ));
    }
    if !fetched.rootfs_dir.join("etc/alembic/argv").is_file() {
        return Err(format!(
            "unpacked OCI rootfs missing etc/alembic/argv at {}",
            fetched.rootfs_dir.display()
        ));
    }

    // 4. Launch the sealed RO upstream OCI rootfs in a SECOND zero-NIC KVM microVM with guest-shim.
    let app_run_dir = runtime_root.join("oci-app-run");
    fs::create_dir_all(&app_run_dir).map_err(|e| format!("mkdir app_run_dir: {e}"))?;
    let app_cfg = BoxConfig {
        kernel: assets.kernel.clone(),
        initramfs: assets.initramfs.clone(),
        rootfs_dir: fetched.rootfs_dir.clone(),
        state: None,
        secrets_dir: None,
        vsock: None,
        egress_vsock: None,
        planner_vsock: None,
        pty_vsock: None,
        memory_mib: 256,
        cpus: 1,
        limits: Some(ResourceLimits::default_for_box(256)),
        runtime_dir: app_run_dir,
        command_override: Vec::new(), // Use OCI Entrypoint + Cmd from /etc/alembic/argv!
        cloud_hypervisor_bin: assets.cloud_hypervisor_bin.clone(),
        virtiofsd_bin: assets.virtiofsd_bin.clone(),
    };
    let app_res = run_ephemeral(&app_cfg, Duration::from_secs(45))
        .map_err(|e| format!("boot unpacked OCI microVM: {e}"))?;
    if app_res.exit_code != 0 {
        return Err(format!(
            "unpacked OCI microVM exited with {}; serial:\n{}",
            app_res.exit_code, app_res.serial_log
        ));
    }
    for needle in [
        "uid=65534",
        "gid=65534",
        "CapEff:\t0000000000000000",
        "CapBnd:\t0000000000000000",
        "hello-from-upstream-oci-microvm",
    ] {
        if !app_res.serial_log.contains(needle) {
            return Err(format!(
                "unpacked OCI microVM serial missing {needle:?};\nserial:\n{}",
                app_res.serial_log
            ));
        }
    }

    println!(
        "[PASS] OCI Fetcher Box: Gatekeeper denied Sensitive cache, isolated zero-NIC Fetcher Box pulled+verified+unpacked upstream OCI image ({}) over AF_VSOCK -> egress-proxy, and second zero-NIC KVM microVM executed sealed RO OCI rootfs as 0-cap uid=65534.",
        fetched.snapshot_id
    );

    // 5. Realistic dynamically linked OCI image flow through alembicctl -> ControlServer ->
    //    DaemonImageManager (layer chain cache) -> VmmWorkspaceExecutor (guest-shim oci-meta.json).
    if let Some(py_layer_path) = std::env::var_os("ALEMBIC_OCI_PYTHON_LAYER").map(PathBuf::from)
        && py_layer_path.is_file()
    {
        run_dynamic_python_oci_flow(root, assets, fetcher_rootfs, &py_layer_path)?;
    }
    Ok(())
}

fn run_dynamic_python_oci_flow(
    root: &Path,
    assets: &RuntimeAssets,
    fetcher_rootfs: &Path,
    py_layer_path: &Path,
) -> Result<(), String> {
    use alembic::daemon::{DaemonImageManager, DriverKind, VmmWorkspaceExecutor};
    use alembic_control_api::{ClientRole, ControlServer, serve_unix_listener_for_role};
    use alembic_oci_fetcher::OciCacheStore;
    use alembic_oci_fetcher::test_registry::OCI_LAYER_GZIP_MEDIA_TYPE;
    use alembicctl::execute;
    use serde_json::Value;
    use std::io::Cursor;
    use std::os::unix::net::UnixListener;
    use std::thread;

    let run_ctl = |sock: &Path, extra: &[&str]| -> Result<Value, String> {
        let mut args = vec!["--socket".to_string(), sock.display().to_string()];
        args.extend(extra.iter().map(|s| (*s).to_string()));
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        execute(&args, &mut stdin, &mut stdout, &mut stderr)
            .map_err(|e| format!("{e}\nstderr: {}", String::from_utf8_lossy(&stderr).trim()))?;
        serde_json::from_slice(&stdout).map_err(|e| {
            format!(
                "parse alembicctl JSON ({e}): {}",
                String::from_utf8_lossy(&stdout)
            )
        })
    };

    let py_layer_gz = fs::read(py_layer_path).map_err(|e| {
        format!(
            "read ALEMBIC_OCI_PYTHON_LAYER {}: {e}",
            py_layer_path.display()
        )
    })?;
    let script_a = b"import os\nassert os.getcwd() == '/opt/work', os.getcwd()\nassert os.environ['ALEMBIC_OCI_TEST'] == 'dyn-ok'\nassert os.getuid() == 65534\nopen('/var/lib/app/py-out.txt', 'w').write('py-dyn-ok\\n')\nprint('PY_OCI_CHECK=OK cwd=' + os.getcwd() + ' env=' + os.environ['ALEMBIC_OCI_TEST'] + ' uid=' + str(os.getuid()))\n";
    let script_b = b"print('PY_OCI_B=OK')\n";
    let layer_a = write_ustar_archive(&[
        TarEntry {
            path: "opt".into(),
            mode: 0o755,
            kind: TarEntryKind::Dir,
        },
        TarEntry {
            path: "opt/work".into(),
            mode: 0o755,
            kind: TarEntryKind::Dir,
        },
        TarEntry {
            path: "opt/work/check.py".into(),
            mode: 0o644,
            kind: TarEntryKind::File(script_a.to_vec()),
        },
    ])
    .map_err(|e| format!("build python layer_a: {e}"))?;
    let layer_b = write_ustar_archive(&[
        TarEntry {
            path: "opt".into(),
            mode: 0o755,
            kind: TarEntryKind::Dir,
        },
        TarEntry {
            path: "opt/work".into(),
            mode: 0o755,
            kind: TarEntryKind::Dir,
        },
        TarEntry {
            path: "opt/work/hello_b.py".into(),
            mode: 0o644,
            kind: TarEntryKind::File(script_b.to_vec()),
        },
    ])
    .map_err(|e| format!("build python layer_b: {e}"))?;

    let cfg_a = OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["python3".into(), "/opt/work/check.py".into()]),
            cmd: None,
            env: Some(vec![
                "PATH=/usr/local/bin:/usr/bin:/bin".into(),
                "ALEMBIC_OCI_TEST=dyn-ok".into(),
            ]),
            working_dir: Some("/opt/work".into()),
        }),
    };
    let cfg_b = OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["python3".into(), "/opt/work/hello_b.py".into()]),
            cmd: None,
            env: Some(vec!["PATH=/usr/local/bin:/usr/bin:/bin".into()]),
            working_dir: Some("/opt/work".into()),
        }),
    };

    let reg = TestRegistry::start().map_err(|e| format!("start dynamic TestRegistry: {e}"))?;
    let pub_a = reg
        .publish_image(
            "upstream/python-app",
            "a",
            &cfg_a,
            &[
                (OCI_LAYER_GZIP_MEDIA_TYPE, py_layer_gz.clone()),
                (OCI_LAYER_TAR_MEDIA_TYPE, layer_a),
            ],
        )
        .map_err(|e| format!("publish python img A: {e}"))?;
    reg.publish_image(
        "upstream/python-app",
        "b",
        &cfg_b,
        &[
            (OCI_LAYER_GZIP_MEDIA_TYPE, py_layer_gz),
            (OCI_LAYER_TAR_MEDIA_TYPE, layer_b),
        ],
    )
    .map_err(|e| format!("publish python img B: {e}"))?;

    let dyn_root = root.join("dyn-daemon");
    let state_root = dyn_root.join("state");
    let rt_dir = dyn_root.join("runtime");
    fs::create_dir_all(&rt_dir).map_err(|e| format!("mkdir dyn runtime: {e}"))?;

    let mut dyn_assets = assets.clone();
    dyn_assets.oci_fetcher_rootfs = fetcher_rootfs.to_path_buf();
    let cache = OciCacheStore::new(state_root.join("oci/cache.json"));

    let mut executor = VmmWorkspaceExecutor::new(dyn_assets.clone(), rt_dir.clone());
    executor.oci_cache = Some(cache.clone());

    let mut img_mgr = DaemonImageManager::new(
        state_root.clone(),
        rt_dir,
        DriverKind::Dir,
        dyn_assets,
        cache,
    );
    img_mgr.dns_resolver = Some(Arc::new(StaticHostResolver {
        allowed_host: "registry.oci.example".into(),
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
    }));
    img_mgr.allow_private_ips_for_test = true;

    let state = StateManager::open(&state_root, state_btrfs::DirCopyDriver)
        .map_err(|e| format!("open dyn state: {e}"))?;
    let server = Arc::new(
        ControlServer::new(state)
            .with_executor(Arc::new(executor))
            .with_image_manager(Arc::new(img_mgr)),
    );
    let op_sock = dyn_root.join("control.sock");
    let listener = UnixListener::bind(&op_sock).map_err(|e| format!("bind dyn sock: {e}"))?;
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Operator);
    });

    // Pull image A via alembicctl image pull (cold miss, L0 fetched once).
    let ref_a = reg.image_ref("registry.oci.example", "upstream/python-app", "a");
    let pull_a = run_ctl(
        &op_sock,
        &["--json", "image", "pull", &ref_a, "--name", "py-a"],
    )?;
    if pull_a["cached_layers_reused"].as_u64() != Some(0) {
        return Err(format!("expected cold miss on py-a, got {pull_a}"));
    }
    if reg.blob_fetch_count(&pub_a.layer_digests[0]) != 1 {
        return Err("expected L0 fetched exactly once on py-a".into());
    }

    // List images via alembicctl image ls.
    let listed = run_ctl(&op_sock, &["--json", "image", "ls"])?;
    if !listed
        .as_array()
        .is_some_and(|arr| arr.iter().any(|i| i["alias"] == "py-a"))
    {
        return Err(format!("image ls missing py-a: {listed}"));
    }

    // Initialize workspace volume and run dynamically linked python3 by bare name (OCI PATH + ENV + WORKDIR).
    run_ctl(
        &op_sock,
        &[
            "--json",
            "volumes",
            "init",
            "work",
            "--mode",
            "branchable",
            "--sensitivity",
            "public",
            "--integrity",
            "trusted",
        ],
    )?;
    let run_a = run_ctl(
        &op_sock,
        &[
            "--json",
            "run",
            "--volume",
            "work",
            "--rootfs",
            "py-a",
            "--yes",
            "--",
            "python3",
            "/opt/work/check.py",
        ],
    )?;
    let output_a = run_a["output"].as_str().unwrap_or("");
    if run_a["exit_code"].as_i64() != Some(0)
        || !output_a.contains("PY_OCI_CHECK=OK cwd=/opt/work env=dyn-ok uid=65534")
    {
        return Err(format!("dynamic python3 OCI run failed: {run_a}"));
    }

    // Pull image B sharing the exact Python base layer: MUST reuse L0 with 0 refetches!
    let ref_b = reg.image_ref("registry.oci.example", "upstream/python-app", "b");
    let pull_b = run_ctl(
        &op_sock,
        &["--json", "image", "pull", &ref_b, "--name", "py-b"],
    )?;
    if pull_b["cached_layers_reused"].as_u64() != Some(1) {
        return Err(format!(
            "expected 1 cached layer reused on py-b, got {pull_b}"
        ));
    }
    if reg.blob_fetch_count(&pub_a.layer_digests[0]) != 1 {
        return Err("expected shared Python base layer L0 NOT to be refetched on py-b".into());
    }

    println!(
        "[PASS] Dynamic Python OCI: alembicctl image pull/ls + zero-NIC KVM run verified dynamic ELF python3, OCI PATH, ENV=dyn-ok, WORKDIR=/opt/work, uid=65534, and RO layer cache reuse (0 refetch of shared base layer)."
    );
    Ok(())
}

/// Resolve paths to OCI fetcher FFI rootfs and static busybox from env.
pub fn oci_verify_assets() -> (PathBuf, PathBuf) {
    let fetcher = std::env::var_os("ALEMBIC_FFI_OCI_FETCHER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/alembic/ffi-oci-fetcher"));
    let busybox = std::env::var_os("ALEMBIC_STATIC_BUSYBOX")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/bin/busybox"));
    (fetcher, busybox)
}
