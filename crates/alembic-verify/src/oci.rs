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
    };

    // 2. Red-Team: Gatekeeper must deny Fetcher Box targeting a Sensitive volume before launch.
    match host.fetch_oci_via_microvm(
        &policy,
        &mut state,
        &runner,
        &image_ref,
        "private-vault",
        "fetch-denied",
        "oci-registry",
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
            &policy,
            &mut state,
            &runner,
            &image_ref,
            "oci-cache",
            "fetch-hello-v1",
            "oci-registry",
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
