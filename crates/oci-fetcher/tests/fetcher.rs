#![forbid(unsafe_code)]

use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use alembic_egress_proxy::{ProxyConfig, ProxyServer, serve_tcp};
use alembic_gatekeeper::{
    DenyReason, EgressClass, HostPolicy, Integrity, Sensitivity, VolumeMode as GateVolumeMode,
    VolumeSpec,
};
use alembic_oci_fetcher::test_registry::{
    OCI_LAYER_GZIP_MEDIA_TYPE, OCI_LAYER_TAR_MEDIA_TYPE, TestRegistry,
};
use alembic_oci_fetcher::{
    FetchMicrovmReq, FetchOptions, FetcherBoxHost, FetcherBoxRunner, ImageRef, OciContainerConfig,
    OciError, OciImageConfig, OciImageMeta, PullCachedOciReq, TarEntry, TarEntryKind, TarLimits,
    allocate_private_run_dir, build_fetcher_workspace_req, build_registry_egress_policy,
    fetch_oci_image, sha256_bytes, unpack_oci_tar, unpack_oci_tar_with_limits, write_ustar_archive,
};
use alembic_vmm::{EgressVsockBridge, EphemeralResult};
use state_btrfs::{DirCopyDriver, StateManager, VolumeMode as StateVolumeMode};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alembic-oci-fetcher-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_config() -> OciImageConfig {
    OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["/bin/hello".to_string()]),
            cmd: Some(vec!["--port".to_string(), "8080".to_string()]),
            env: Some(vec!["APP_ENV=prod".to_string()]),
            working_dir: Some("/app".to_string()),
        }),
    }
}

#[test]
fn end_to_end_multi_layer_fetch_with_whiteouts_and_guest_shim_prep() {
    let reg = TestRegistry::start().expect("start test registry");

    // Layer 1: base files, directory with stale files, intra-root symlink & hardlink.
    let layer1 = write_ustar_archive(&[
        TarEntry::dir("./bin/", 0o755),
        TarEntry::file("./bin/hello", 0o755, b"#!/bin/sh\necho hello\n"),
        TarEntry::symlink("bin/hello-link", "hello"),
        TarEntry::hardlink("bin/hello-hard", "./bin/hello"),
        TarEntry::dir("app/", 0o755),
        TarEntry::file("app/keep.txt", 0o644, b"keep-v1"),
        TarEntry::file("app/remove-me.txt", 0o644, b"stale"),
        TarEntry::dir("app/opaque-dir/", 0o755),
        TarEntry::file("app/opaque-dir/old1.txt", 0o644, b"old1"),
        TarEntry::file("app/opaque-dir/old2.txt", 0o644, b"old2"),
    ])
    .expect("build layer1");

    // Layer 2: deletes remove-me.txt via .wh., clears opaque-dir via .wh..wh..opq, updates keep.txt.
    let layer2 = write_ustar_archive(&[
        TarEntry::file("app/.wh.remove-me.txt", 0o644, b""),
        TarEntry::file("app/opaque-dir/.wh..wh..opq", 0o644, b""),
        TarEntry::file("app/opaque-dir/fresh.txt", 0o644, b"fresh"),
        TarEntry::file("app/keep.txt", 0o644, b"keep-v2"),
    ])
    .expect("build layer2");

    let published = reg
        .publish_image(
            "demo/hello",
            "latest",
            &sample_config(),
            &[
                (OCI_LAYER_TAR_MEDIA_TYPE, layer1),
                (OCI_LAYER_TAR_MEDIA_TYPE, layer2),
            ],
        )
        .expect("publish image");

    let out = TempDir::new("e2e-direct");
    let image_ref = reg.image_ref("127.0.0.1", "demo/hello", "latest");
    let res = fetch_oci_image(&image_ref, out.path(), &FetchOptions::direct())
        .expect("fetch_oci_image direct");

    assert_eq!(res.meta.image_ref, image_ref);
    assert_eq!(res.meta.manifest_sha256, published.manifest_sha256);
    assert_eq!(res.meta.config_digest, published.config_digest);
    assert_eq!(res.meta.layer_digests, published.layer_digests);
    assert_eq!(res.meta.argv, vec!["/bin/hello", "--port", "8080"]);
    assert_eq!(res.stats.whiteouts, 2);

    // Verify whiteouts applied and whiteout marker files themselves were NOT materialized.
    let rootfs = &res.rootfs_dir;
    assert_eq!(
        fs::read_to_string(rootfs.join("app/keep.txt")).unwrap(),
        "keep-v2"
    );
    assert!(!rootfs.join("app/remove-me.txt").exists());
    assert!(!rootfs.join("app/.wh.remove-me.txt").exists());
    assert!(!rootfs.join("app/opaque-dir/old1.txt").exists());
    assert!(!rootfs.join("app/opaque-dir/old2.txt").exists());
    assert!(!rootfs.join("app/opaque-dir/.wh..wh..opq").exists());
    assert_eq!(
        fs::read_to_string(rootfs.join("app/opaque-dir/fresh.txt")).unwrap(),
        "fresh"
    );

    // Verify intra-root symlink and hardlink.
    assert_eq!(
        fs::read_link(rootfs.join("bin/hello-link")).unwrap(),
        Path::new("hello")
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("bin/hello-hard")).unwrap(),
        "#!/bin/sh\necho hello\n"
    );

    // Verify alembic-guest-shim mountpoints, argv, passwd, hosts, and oci-meta.json.
    for mp in [
        "proc",
        "sys",
        "dev",
        "tmp",
        "var/lib/app",
        "run/alembic/secrets",
        "etc/alembic",
    ] {
        assert!(rootfs.join(mp).is_dir(), "missing guest mountpoint {mp}");
    }
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/alembic/argv")).unwrap(),
        "/bin/hello\n--port\n8080\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/passwd")).unwrap(),
        "nobody:x:65534:65534:nobody:/tmp:/bin/sh\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/hosts")).unwrap(),
        "127.0.0.1 localhost\n"
    );

    let disk_meta: OciImageMeta =
        serde_json::from_slice(&fs::read(&res.meta_path).unwrap()).unwrap();
    assert_eq!(disk_meta, res.meta);
}

#[test]
fn fetch_via_egress_proxy_succeeds_for_allowed_registry_and_blocks_other_hosts() {
    let reg = TestRegistry::start().expect("start test registry");
    let layer = write_ustar_archive(&[TarEntry::file("bin/app", 0o755, b"ok")]).unwrap();
    reg.publish_image(
        "org/app",
        "v1",
        &sample_config(),
        &[(OCI_LAYER_TAR_MEDIA_TYPE, layer)],
    )
    .unwrap();

    let allowed_ref = reg.image_ref("registry.local", "org/app", "v1");
    let parsed = ImageRef::parse(&allowed_ref).unwrap();
    let egress_policy = build_registry_egress_policy("oci-registry", &parsed).unwrap();

    let mut proxy_cfg = ProxyConfig::new(egress_policy);
    proxy_cfg.allow_private_ips_for_test = true;
    let resolver = Arc::new(|_host: &str, _port: u16| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let proxy = Arc::new(ProxyServer::new(proxy_cfg, resolver));

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let _ = serve_tcp(listener, proxy);
    });

    // Allowed host succeeds via HTTP_PROXY.
    let out = TempDir::new("proxy-allowed");
    let opts = FetchOptions {
        proxy_url: Some(format!("http://{proxy_addr}")),
        allow_direct: false,
        ..FetchOptions::default()
    };
    let res = fetch_oci_image(&allowed_ref, out.path(), &opts)
        .expect("fetch via egress-proxy for allowlisted registry");
    assert_eq!(
        fs::read_to_string(res.rootfs_dir.join("bin/app")).unwrap(),
        "ok"
    );

    // Disallowed registry host is blocked with HTTP 403 by egress-proxy.
    let out_blocked = TempDir::new("proxy-blocked");
    let blocked_ref = reg.image_ref("evil.example.com", "org/app", "v1");
    let err = fetch_oci_image(&blocked_ref, out_blocked.path(), &opts)
        .expect_err("disallowed host must be rejected by egress-proxy");
    assert!(
        matches!(err, OciError::Http { status: 403, .. }),
        "expected HTTP 403 from egress-proxy, got {err:?}"
    );
}

#[test]
fn fetch_supports_gzip_compressed_oci_layer() {
    let raw_tar = write_ustar_archive(&[TarEntry::file("hello.txt", 0o644, b"from-gzip")]).unwrap();
    let Ok(mut child) = Command::new("gzip")
        .arg("-c")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        // Skip only if gzip binary is unavailable in this environment.
        return;
    };
    child.stdin.take().unwrap().write_all(&raw_tar).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());

    let reg = TestRegistry::start().unwrap();
    reg.publish_image(
        "demo/gz",
        "v1",
        &sample_config(),
        &[(OCI_LAYER_GZIP_MEDIA_TYPE, output.stdout)],
    )
    .unwrap();

    let out = TempDir::new("gzip-layer");
    let image_ref = reg.image_ref("127.0.0.1", "demo/gz", "v1");
    let res = fetch_oci_image(&image_ref, out.path(), &FetchOptions::direct()).unwrap();
    assert_eq!(
        fs::read_to_string(res.rootfs_dir.join("hello.txt")).unwrap(),
        "from-gzip"
    );
}

#[test]
fn redteam_tampered_config_and_layer_digests_are_rejected() {
    let reg = TestRegistry::start().unwrap();
    let layer = write_ustar_archive(&[TarEntry::file("payload.txt", 0o644, b"clean")]).unwrap();
    let published = reg
        .publish_image(
            "demo/tamper",
            "v1",
            &sample_config(),
            &[(OCI_LAYER_TAR_MEDIA_TYPE, layer)],
        )
        .unwrap();

    // 1. Tamper with config blob under its original digest.
    reg.publish_raw_blob(
        "demo/tamper",
        &published.config_digest,
        br#"{"config":{"Entrypoint":["/bin/pwn"]}}"#.to_vec(),
    );
    let out1 = TempDir::new("tampered-config");
    let image_ref = reg.image_ref("127.0.0.1", "demo/tamper", "v1");
    let err = fetch_oci_image(&image_ref, out1.path(), &FetchOptions::direct())
        .expect_err("tampered config blob must fail SHA-256 verification");
    assert!(
        matches!(err, OciError::DigestMismatch { .. }),
        "expected DigestMismatch, got {err:?}"
    );
    assert!(!out1.path().join("rootfs/payload.txt").exists());

    // 2. Restore clean config, tamper with layer blob under its original digest.
    let reg2 = TestRegistry::start().unwrap();
    let layer2 = write_ustar_archive(&[TarEntry::file("payload.txt", 0o644, b"clean")]).unwrap();
    let published2 = reg2
        .publish_image(
            "demo/tamper-layer",
            "v1",
            &sample_config(),
            &[(OCI_LAYER_TAR_MEDIA_TYPE, layer2)],
        )
        .unwrap();
    let evil_layer = write_ustar_archive(&[TarEntry::file("pwned.txt", 0o644, b"evil")]).unwrap();
    reg2.publish_raw_blob(
        "demo/tamper-layer",
        &published2.layer_digests[0],
        evil_layer,
    );

    let out2 = TempDir::new("tampered-layer");
    let image_ref2 = reg2.image_ref("127.0.0.1", "demo/tamper-layer", "v1");
    let err2 = fetch_oci_image(&image_ref2, out2.path(), &FetchOptions::direct())
        .expect_err("tampered layer blob must fail SHA-256 verification BEFORE unpacking");
    assert!(
        matches!(err2, OciError::DigestMismatch { .. }),
        "expected DigestMismatch, got {err2:?}"
    );
    // Confirm the tampered layer was NEVER unpacked.
    assert!(!out2.path().join("rootfs/pwned.txt").exists());
}

#[test]
fn redteam_malicious_tar_layers_are_rejected() {
    let cases: Vec<(&str, Vec<TarEntry>)> = vec![
        (
            "parent-traversal",
            vec![TarEntry::file("../../escape.txt", 0o644, b"escape")],
        ),
        (
            "nested-parent-traversal",
            vec![TarEntry::file("a/b/../../../escape.txt", 0o644, b"escape")],
        ),
        (
            "absolute-path",
            vec![TarEntry::file("/etc/shadow", 0o644, b"root::0:0")],
        ),
        (
            "dotslash-absolute-path",
            vec![TarEntry::file(".//etc/shadow", 0o644, b"root::0:0")],
        ),
        (
            "escaping-relative-symlink",
            vec![TarEntry::symlink("a/escape", "../../etc/passwd")],
        ),
        (
            "absolute-symlink",
            vec![TarEntry::symlink("link", "/etc/shadow")],
        ),
        (
            "escaping-hardlink",
            vec![TarEntry::hardlink("hl", "../../etc/passwd")],
        ),
        (
            "absolute-hardlink",
            vec![TarEntry::hardlink("hl", "/etc/passwd")],
        ),
        (
            "setuid-file",
            vec![TarEntry::file("bin/su", 0o4755, b"elf")],
        ),
        (
            "setgid-file",
            vec![TarEntry::file("bin/wall", 0o2755, b"elf")],
        ),
        ("setgid-dir", vec![TarEntry::dir("var/shared", 0o2755)]),
        ("fifo-member", vec![TarEntry::fifo("tmp/pipe", 0o644)]),
        (
            "char-device",
            vec![TarEntry {
                path: "dev/zero".into(),
                mode: 0o666,
                kind: TarEntryKind::CharDev,
            }],
        ),
        (
            "block-device",
            vec![TarEntry {
                path: "dev/sda".into(),
                mode: 0o660,
                kind: TarEntryKind::BlockDev,
            }],
        ),
        (
            "symlink-parent-traversal",
            vec![
                TarEntry::dir("sub", 0o755),
                TarEntry::symlink("alias", "sub"),
                TarEntry::file("alias/evil.txt", 0o644, b"via-symlink"),
            ],
        ),
    ];

    for (label, entries) in cases {
        let tar_bytes = write_ustar_archive(&entries).expect("build malicious tar");
        let dest = TempDir::new(label);
        let err = unpack_oci_tar(Cursor::new(&tar_bytes), dest.path())
            .expect_err(&format!("malicious tar case '{label}' MUST be rejected"));
        assert!(
            matches!(err, OciError::Tar(_)),
            "expected OciError::Tar for {label}, got {err:?}"
        );
    }
}

#[test]
fn redteam_tar_limits_enforce_max_files_bytes_and_depth() {
    let dest = TempDir::new("limits");

    // 1. Exceed max_bytes.
    let big = write_ustar_archive(&[TarEntry::file("big.bin", 0o644, vec![b'A'; 1024])]).unwrap();
    let err = unpack_oci_tar_with_limits(
        Cursor::new(&big),
        dest.path(),
        TarLimits {
            max_files: 10,
            max_bytes: 512,
            max_depth: 16,
        },
    )
    .expect_err("oversized tar must be rejected");
    assert!(matches!(err, OciError::Tar(_)));

    // 2. Exceed max_files.
    let many = write_ustar_archive(&[
        TarEntry::file("f1", 0o644, b"1"),
        TarEntry::file("f2", 0o644, b"2"),
        TarEntry::file("f3", 0o644, b"3"),
    ])
    .unwrap();
    let err = unpack_oci_tar_with_limits(
        Cursor::new(&many),
        dest.path(),
        TarLimits {
            max_files: 2,
            max_bytes: 1024,
            max_depth: 16,
        },
    )
    .expect_err("too many tar entries must be rejected");
    assert!(matches!(err, OciError::Tar(_)));

    // 3. Exceed max_depth.
    let deep = write_ustar_archive(&[TarEntry::file("a/b/c/d/e/file", 0o644, b"x")]).unwrap();
    let err = unpack_oci_tar_with_limits(
        Cursor::new(&deep),
        dest.path(),
        TarLimits {
            max_files: 10,
            max_bytes: 1024,
            max_depth: 4,
        },
    )
    .expect_err("excessive path depth must be rejected");
    assert!(matches!(err, OciError::Tar(_)));
}

type MockBehavior = Box<dyn Fn(&Path, &Path, &EgressVsockBridge, &str) -> Result<i32, OciError>>;

struct MockFetcherRunner {
    run_base: PathBuf,
    calls: AtomicUsize,
    /// Optional closure simulating the guest Fetcher Box writing into `state_branch_dir`.
    behavior: MockBehavior,
}

impl FetcherBoxRunner for MockFetcherRunner {
    fn prepare_run_dir(&self) -> Result<PathBuf, OciError> {
        allocate_private_run_dir(&self.run_base, "mock-fetcher")
    }

    fn run_fetcher_box(
        &self,
        run_dir: &Path,
        state_branch_dir: &Path,
        egress_bridge: &EgressVsockBridge,
        image_ref: &str,
        _timeout: Duration,
    ) -> Result<EphemeralResult, OciError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let code = (self.behavior)(run_dir, state_branch_dir, egress_bridge, image_ref)?;
        Ok(EphemeralResult {
            exit_code: code,
            serial_log: format!("alembic-guest-shim: exit={code}\n"),
        })
    }
}

#[test]
fn redteam_gatekeeper_denies_fetcher_box_when_oci_cache_is_sensitive() {
    let tmp = TempDir::new("gatekeeper-sensitive-deny");
    let mut state = StateManager::open(tmp.path().join("state"), DirCopyDriver).unwrap();
    state
        .init_volume("oci-cache", StateVolumeMode::Branchable)
        .unwrap();

    // HostPolicy marks `oci-cache` as `Sensitive` without opting in `oci-registry-fetch`.
    let mut host_policy = HostPolicy::default();
    host_policy
        .upsert_volume(VolumeSpec {
            id: "oci-cache".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Trusted,
        })
        .unwrap();

    // Double-check WorkspaceReq invariants directly.
    let ws_req = build_fetcher_workspace_req("fetch-1", "oci-cache", "oci-registry-fetch");
    assert_eq!(ws_req.integrity, Integrity::Untrusted);
    assert!(ws_req.secrets.is_empty());
    assert_eq!(
        ws_req.egress,
        EgressClass::Restricted {
            policy_id: "oci-registry-fetch".into()
        }
    );

    let runner = MockFetcherRunner {
        run_base: tmp.path().join("run"),
        calls: AtomicUsize::new(0),
        behavior: Box::new(|_, _, _, _| Ok(0)),
    };

    let host = FetcherBoxHost::default();
    let err = host
        .fetch_oci_via_microvm(
            &mut state,
            &runner,
            &FetchMicrovmReq {
                host_policy: &host_policy,
                image_ref: "registry.local:5000/demo/hello:latest",
                cache_volume: "oci-cache",
                branch_id: "fetch-1",
                policy_id: "oci-registry-fetch",
            },
        )
        .expect_err("Gatekeeper MUST deny Fetcher Box when oci-cache is Sensitive");

    match err {
        OciError::PolicyDenied(decision) => {
            assert!(!decision.admitted);
            assert!(
                decision.reasons.iter().any(|r| matches!(
                    r,
                    DenyReason::ExfiltrationRestrictedEgressNotOptedIn { policy_id, .. }
                        if policy_id == "oci-registry-fetch"
                )),
                "expected ExfiltrationRestrictedEgressNotOptedIn, got {:?}",
                decision.reasons
            );
        }
        other => panic!("expected OciError::PolicyDenied, got {other:?}"),
    }

    // Must fail closed BEFORE launching microVM or mutating StateManager branches.
    assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
    assert!(state.status().unwrap().branches.is_empty());
}

#[test]
fn fetcher_box_host_orchestrates_gatekeeper_egress_proxy_and_commits_ro_snapshot() {
    let reg = TestRegistry::start().unwrap();
    let layer = write_ustar_archive(&[
        TarEntry::dir("bin/", 0o755),
        TarEntry::file("bin/hello", 0o755, b"#!/bin/sh\necho ok\n"),
    ])
    .unwrap();
    let published = reg
        .publish_image(
            "demo/hello",
            "v1",
            &sample_config(),
            &[(OCI_LAYER_TAR_MEDIA_TYPE, layer)],
        )
        .unwrap();

    let tmp = TempDir::new("host-e2e");
    let mut state = StateManager::open(tmp.path().join("state"), DirCopyDriver).unwrap();
    state
        .init_volume("oci-cache", StateVolumeMode::Branchable)
        .unwrap();

    let mut host_policy = HostPolicy::default();
    host_policy
        .upsert_volume(VolumeSpec {
            id: "oci-cache".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Untrusted,
        })
        .unwrap();

    let reg_port = reg.port();
    let image_ref = reg.image_ref("registry.local", "demo/hello", "v1");

    // Mock microVM runner verifies the host egress-proxy unix socket is live and enforces the
    // registry-only allowlist (denying evil.example.com with 403), then performs fetch_oci_image.
    let runner = MockFetcherRunner {
        run_base: tmp.path().join("run"),
        calls: AtomicUsize::new(0),
        behavior: Box::new(move |run_dir, state_branch_dir, bridge, _img| {
            let sock_path = run_dir.join(format!("vsock.sock_{}", bridge.host_vsock_port));
            assert!(
                sock_path.exists(),
                "host egress-proxy socket {} must exist before VM launch",
                sock_path.display()
            );

            // Probe host egress-proxy over the vsock unix socket with a disallowed host -> 403.
            let mut sock = UnixStream::connect(&sock_path)?;
            sock.write_all(
                b"GET http://evil.example.com:80/secret HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n",
            )?;
            let mut resp = String::new();
            sock.read_to_string(&mut resp)?;
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "expected 403 from host egress-proxy for disallowed host, got: {resp}"
            );

            // Unpack directly from the test registry into the mounted state branch dir.
            let direct_ref = format!("127.0.0.1:{reg_port}/demo/hello:v1");
            fetch_oci_image(&direct_ref, state_branch_dir, &FetchOptions::direct())?;
            Ok(0)
        }),
    };

    let host = FetcherBoxHost::default();
    let snap = host
        .fetch_oci_via_microvm(
            &mut state,
            &runner,
            &FetchMicrovmReq {
                host_policy: &host_policy,
                image_ref: &image_ref,
                cache_volume: "oci-cache",
                branch_id: "fetch-hello",
                policy_id: "oci-registry-fetch",
            },
        )
        .expect("FetcherBoxHost must commit Public cache volume snapshot");

    assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
    assert!(snap.rootfs_dir.is_dir());
    assert_eq!(snap.rootfs_dir, snap.snapshot_dir.join("rootfs"));
    assert_eq!(snap.meta.manifest_sha256, published.manifest_sha256);
    assert_eq!(
        fs::read_to_string(snap.rootfs_dir.join("etc/alembic/argv")).unwrap(),
        "/bin/hello\n--port\n8080\n"
    );
    assert_eq!(
        fs::read_to_string(snap.rootfs_dir.join("bin/hello")).unwrap(),
        "#!/bin/sh\necho ok\n"
    );
    // Branch was cleanly committed and detached.
    let status = state.status().unwrap();
    assert!(status.branches.is_empty());
    assert_eq!(status.volumes[0].head, snap.snapshot_id);
}

#[test]
fn redteam_host_rejects_and_discards_branch_if_compromised_fetcher_drops_hostile_entries() {
    let tmp = TempDir::new("host-hostile-reject");
    let mut state = StateManager::open(tmp.path().join("state"), DirCopyDriver).unwrap();
    let init_vol = state
        .init_volume("oci-cache", StateVolumeMode::Branchable)
        .unwrap();

    let mut host_policy = HostPolicy::default();
    host_policy
        .upsert_volume(VolumeSpec {
            id: "oci-cache".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Untrusted,
        })
        .unwrap();

    // Simulate a compromised Fetcher Box guest creating a setuid binary + escaping symlink.
    let runner = MockFetcherRunner {
        run_base: tmp.path().join("run"),
        calls: AtomicUsize::new(0),
        behavior: Box::new(|_, branch_dir, _, _| {
            let rootfs = branch_dir.join("rootfs");
            fs::create_dir_all(&rootfs)?;
            // In Nix build sandboxes `chmod 0o4755` can fail with EPERM; plant two escaping
            // symlinks unconditionally plus setuid when the kernel permits it.
            let suid = rootfs.join("suid-backdoor");
            fs::write(&suid, b"evil")?;
            let _ = fs::set_permissions(&suid, fs::Permissions::from_mode(0o4755));
            symlink("/etc/shadow", rootfs.join("escape-link"))?;
            symlink("../../etc/passwd", rootfs.join("rel-escape-link"))?;
            fs::write(branch_dir.join("oci-meta.json"), b"{}")?;
            Ok(0)
        }),
    };

    let host = FetcherBoxHost::default();
    let err = host
        .fetch_oci_via_microvm(
            &mut state,
            &runner,
            &FetchMicrovmReq {
                host_policy: &host_policy,
                image_ref: "registry.local:5000/demo/evil:v1",
                cache_volume: "oci-cache",
                branch_id: "fetch-evil",
                policy_id: "oci-registry-fetch",
            },
        )
        .expect_err("compromised Fetcher Box dropping hostile entries must be rejected");

    assert!(
        matches!(err, OciError::HostileEntries(ref entries) if entries.len() >= 2),
        "expected HostileEntries with >= 2 entries, got {err:?}"
    );
    // Volume HEAD must remain untouched and uncommitted branch must be discarded.
    let status = state.status().unwrap();
    assert!(status.branches.is_empty());
    assert_eq!(status.volumes[0].head, init_vol.head);
}

#[test]
fn alembic_oci_fetch_binary_honors_http_proxy_and_fails_closed_without_proxy() {
    let reg = TestRegistry::start().unwrap();
    let layer = write_ustar_archive(&[TarEntry::file("bin/hello", 0o755, b"hi")]).unwrap();
    reg.publish_image(
        "demo/cli",
        "v1",
        &sample_config(),
        &[(OCI_LAYER_TAR_MEDIA_TYPE, layer)],
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_alembic-oci-fetch");
    let image_ref = reg.image_ref("registry.local", "demo/cli", "v1");

    // Without HTTP_PROXY (and without --direct), binary must fail closed.
    let out_fail = TempDir::new("cli-no-proxy");
    let status = Command::new(bin)
        .args(["--image", &image_ref, "--out"])
        .arg(out_fail.path())
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .status()
        .expect("run alembic-oci-fetch without proxy");
    assert!(
        !status.success(),
        "binary must fail closed without HTTP_PROXY"
    );

    // With HTTP_PROXY pointing at egress-proxy, binary fetches and unpacks cleanly.
    let parsed = ImageRef::parse(&image_ref).unwrap();
    let mut proxy_cfg = ProxyConfig::new(build_registry_egress_policy("cli-oci", &parsed).unwrap());
    proxy_cfg.allow_private_ips_for_test = true;
    let resolver = Arc::new(|_: &str, _: u16| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let proxy = Arc::new(ProxyServer::new(proxy_cfg, resolver));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let _ = serve_tcp(listener, proxy);
    });

    let out_ok = TempDir::new("cli-with-proxy");
    let output = Command::new(bin)
        .args(["--image", &image_ref, "--out"])
        .arg(out_ok.path())
        .env("HTTP_PROXY", format!("http://{proxy_addr}"))
        .output()
        .expect("run alembic-oci-fetch with HTTP_PROXY");
    assert!(
        output.status.success(),
        "alembic-oci-fetch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(out_ok.path().join("rootfs/bin/hello")).unwrap(),
        "hi"
    );
    assert!(out_ok.path().join("oci-meta.json").is_file());
}

#[test]
fn sha256_bytes_matches_known_vector() {
    assert_eq!(
        sha256_bytes(b"hello world"),
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );
}

#[test]
fn redteam_sensitive_volume_denied_even_when_policy_opted_in() {
    let tmp = TempDir::new("host-sensitive-opted-in");
    let mut state = StateManager::open(tmp.path().join("state"), DirCopyDriver).unwrap();
    state
        .init_volume("oci-cache", StateVolumeMode::Branchable)
        .unwrap();

    let mut host_policy = HostPolicy::default();
    host_policy
        .upsert_volume(VolumeSpec {
            id: "oci-cache".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Sensitive,
            integrity: Integrity::Untrusted,
        })
        .unwrap();
    host_policy
        .allow_restricted_tainted_policy("oci-registry-fetch")
        .unwrap();

    let runner = MockFetcherRunner {
        run_base: tmp.path().join("run"),
        calls: AtomicUsize::new(0),
        behavior: Box::new(|_, _, _, _| Ok(0)),
    };

    let host = FetcherBoxHost::default();
    let err = host
        .fetch_oci_via_microvm(
            &mut state,
            &runner,
            &FetchMicrovmReq {
                host_policy: &host_policy,
                image_ref: "registry.local:5000/demo/hello:latest",
                cache_volume: "oci-cache",
                branch_id: "fetch-opted-in",
                policy_id: "oci-registry-fetch",
            },
        )
        .expect_err("Sensitive volume MUST be denied even when policy_id is opted in");

    assert!(
        matches!(err, OciError::InvalidConfig(ref msg) if msg.contains("Sensitivity::Public")),
        "expected InvalidConfig mentioning Sensitivity::Public, got {err:?}"
    );
    assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
    assert!(state.status().unwrap().branches.is_empty());
}

#[test]
fn redteam_trusted_volume_denied_as_oci_cache_target() {
    let tmp = TempDir::new("host-trusted-denied");
    let mut state = StateManager::open(tmp.path().join("state"), DirCopyDriver).unwrap();
    state
        .init_volume("oci-cache", StateVolumeMode::Branchable)
        .unwrap();

    let mut host_policy = HostPolicy::default();
    host_policy
        .upsert_volume(VolumeSpec {
            id: "oci-cache".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Trusted,
        })
        .unwrap();

    let runner = MockFetcherRunner {
        run_base: tmp.path().join("run"),
        calls: AtomicUsize::new(0),
        behavior: Box::new(|_, _, _, _| Ok(0)),
    };

    let host = FetcherBoxHost::default();
    let err = host
        .fetch_oci_via_microvm(
            &mut state,
            &runner,
            &FetchMicrovmReq {
                host_policy: &host_policy,
                image_ref: "registry.local:5000/demo/hello:latest",
                cache_volume: "oci-cache",
                branch_id: "fetch-trusted",
                policy_id: "oci-registry-fetch",
            },
        )
        .expect_err("Trusted volume MUST be denied as OCI cache target");

    assert!(
        matches!(err, OciError::InvalidConfig(ref msg) if msg.contains("Integrity::Untrusted")),
        "expected InvalidConfig mentioning Integrity::Untrusted, got {err:?}"
    );
    assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
    assert!(state.status().unwrap().branches.is_empty());
}

#[test]
fn redteam_second_fetch_on_same_out_dir_wipes_stale_files() {
    let reg = TestRegistry::start().unwrap();
    let layer1 = write_ustar_archive(&[
        TarEntry::dir("app/", 0o755),
        TarEntry::file("app/stale-from-v1.txt", 0o644, b"stale"),
        TarEntry::file("app/shared.txt", 0o644, b"v1"),
    ])
    .unwrap();
    let layer2 = write_ustar_archive(&[
        TarEntry::dir("app/", 0o755),
        TarEntry::file("app/shared.txt", 0o644, b"v2"),
        TarEntry::file("app/only-v2.txt", 0o644, b"fresh"),
    ])
    .unwrap();

    reg.publish_image(
        "demo/img",
        "v1",
        &sample_config(),
        &[(OCI_LAYER_TAR_MEDIA_TYPE, layer1)],
    )
    .unwrap();
    reg.publish_image(
        "demo/img",
        "v2",
        &sample_config(),
        &[(OCI_LAYER_TAR_MEDIA_TYPE, layer2)],
    )
    .unwrap();

    let out = TempDir::new("reuse-out-dir");
    let ref_v1 = reg.image_ref("127.0.0.1", "demo/img", "v1");
    let ref_v2 = reg.image_ref("127.0.0.1", "demo/img", "v2");

    let res1 = fetch_oci_image(&ref_v1, out.path(), &FetchOptions::direct()).unwrap();
    assert!(res1.rootfs_dir.join("app/stale-from-v1.txt").exists());

    let res2 = fetch_oci_image(&ref_v2, out.path(), &FetchOptions::direct()).unwrap();
    assert!(
        !res2.rootfs_dir.join("app/stale-from-v1.txt").exists(),
        "stale file from first image must be wiped on second fetch"
    );
    assert_eq!(
        fs::read_to_string(res2.rootfs_dir.join("app/shared.txt")).unwrap(),
        "v2"
    );
    assert_eq!(
        fs::read_to_string(res2.rootfs_dir.join("app/only-v2.txt")).unwrap(),
        "fresh"
    );
}

#[test]
fn redteam_whiteout_flood_hits_max_files_limit() {
    let dest = TempDir::new("whiteout-flood");
    let flood = write_ustar_archive(&[
        TarEntry::file(".wh.a", 0o644, b""),
        TarEntry::file(".wh.b", 0o644, b""),
        TarEntry::file(".wh..wh..opq", 0o644, b""),
        TarEntry::file(".wh.c", 0o644, b""),
    ])
    .unwrap();

    let err = unpack_oci_tar_with_limits(
        Cursor::new(&flood),
        dest.path(),
        TarLimits {
            max_files: 3,
            max_bytes: 1024,
            max_depth: 16,
        },
    )
    .expect_err("whiteout flood exceeding max_files MUST be rejected");
    assert!(
        matches!(err, OciError::Tar(ref msg) if msg.contains("limit")),
        "expected entry count limit error, got {err:?}"
    );
}

#[test]
fn redteam_chained_relative_symlink_escape_and_loops_are_rejected() {
    let cases: Vec<(&str, Vec<TarEntry>)> = vec![
        (
            "chained-escape-forward",
            vec![
                TarEntry::dir("a/b", 0o755),
                TarEntry::symlink("a/b/l1", "../.."),
                TarEntry::dir("x", 0o755),
                TarEntry::symlink("x/l2", "../a/b/l1/../../.."),
            ],
        ),
        (
            "chained-escape-reverse-order",
            vec![
                TarEntry::dir("x", 0o755),
                TarEntry::symlink("x/l2", "../a/b/l1/../../.."),
                TarEntry::dir("a/b", 0o755),
                TarEntry::symlink("a/b/l1", "../.."),
            ],
        ),
        ("symlink-self-loop", vec![TarEntry::symlink("loop", "loop")]),
        (
            "symlink-mutual-loop",
            vec![
                TarEntry::symlink("alpha", "beta"),
                TarEntry::symlink("beta", "alpha"),
            ],
        ),
    ];

    for (label, entries) in cases {
        let tar_bytes = write_ustar_archive(&entries).expect("build malicious symlink tar");
        let dest = TempDir::new(label);
        let err = unpack_oci_tar(Cursor::new(&tar_bytes), dest.path())
            .expect_err(&format!("symlink attack '{label}' MUST be rejected"));
        assert!(
            matches!(err, OciError::Tar(_)),
            "expected OciError::Tar for {label}, got {err:?}"
        );
    }
}

#[test]
fn fetch_https_gzipped_oci_image_via_egress_proxy_connect_tunnel() {
    use alembic_egress_proxy::{
        AllowedTarget, DnsResolver, EgressPolicy, ProxyConfig, ProxyServer,
    };
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::collections::BTreeMap;
    use std::io::Write as _;
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::sync::Arc;
    use std::thread;

    let raw_tar = write_ustar_archive(&[
        TarEntry::dir("bin", 0o755),
        TarEntry::file(
            "bin/hello",
            0o755,
            b"#!/bin/sh\necho gzip-https-ok\n".to_vec(),
        ),
    ])
    .expect("build tar");
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw_tar).expect("gzip write");
    let gz_bytes = enc.finish().expect("gzip finish");
    let layer_digest = format!("sha256:{}", alembic_oci_fetcher::sha256_bytes(&gz_bytes));

    let cfg_json = br#"{"config":{"Entrypoint":["/bin/hello"]}}"#.to_vec();
    let cfg_digest = format!("sha256:{}", alembic_oci_fetcher::sha256_bytes(&cfg_json));

    let manifest_json = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{cfg_digest}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{layer_digest}","size":{}}}]}}"#,
        cfg_json.len(),
        gz_bytes.len()
    )
    .into_bytes();

    let mut routes: BTreeMap<String, (String, Vec<u8>)> = BTreeMap::new();
    routes.insert(
        "/v2/org/app/manifests/latest".into(),
        (
            "application/vnd.oci.image.manifest.v1+json".into(),
            manifest_json,
        ),
    );
    routes.insert(
        format!("/v2/org/app/blobs/{cfg_digest}"),
        ("application/octet-stream".into(), cfg_json),
    );
    routes.insert(
        format!("/v2/org/app/blobs/{layer_digest}"),
        (
            "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            gz_bytes,
        ),
    );
    let routes = Arc::new(routes);

    let cert = rcgen::generate_simple_self_signed(vec!["registry.example".to_owned()])
        .expect("self-signed registry cert");
    let ca_pem = cert.cert.pem().into_bytes();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    #[expect(
        deprecated,
        reason = "ring provider intentionally used for compact offline Nix builds"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let tls_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key_der.into())
            .expect("rustls server config"),
    );

    let reg_listener = TcpListener::bind("127.0.0.1:0").expect("bind tls registry");
    let reg_port = reg_listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in reg_listener.incoming().flatten() {
            let routes = Arc::clone(&routes);
            let tls_cfg = Arc::clone(&tls_cfg);
            thread::spawn(move || {
                let Ok(sc) = rustls::ServerConnection::new(tls_cfg) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(sc, conn);
                let mut buf = [0u8; 4096];
                let mut req = Vec::new();
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let first = String::from_utf8_lossy(&req)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = first.split_whitespace().nth(1).unwrap_or("");
                if let Some((ct, body)) = routes.get(path) {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(body);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            });
        }
    });

    let mut proxy_cfg = ProxyConfig::new(EgressPolicy {
        policy_id: "oci-tls".into(),
        allowed_targets: vec![AllowedTarget {
            host: "registry.example".into(),
            port: reg_port,
            allow_connect: true,
            force_tls: false,
            auth_header: None,
        }],
    });
    proxy_cfg.allow_private_ips_for_test = true;
    let resolver: Arc<dyn DnsResolver> =
        Arc::new(|_host: &str, _port: u16| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_srv = Arc::new(ProxyServer::new(proxy_cfg, resolver));
    thread::spawn(move || {
        let _ = alembic_egress_proxy::serve_tcp(proxy_listener, proxy_srv);
    });

    let out = TempDir::new("https-gz-oci");
    let opts = FetchOptions {
        proxy_url: Some(format!("http://{proxy_addr}")),
        allow_direct: false,
        extra_ca_pem: Some(ca_pem),
        timeout: std::time::Duration::from_secs(5),
        ..FetchOptions::default()
    };
    let fetched = fetch_oci_image(
        &format!("https://registry.example:{reg_port}/org/app:latest"),
        out.path(),
        &opts,
    )
    .expect("HTTPS gzipped OCI fetch through CONNECT proxy must succeed");
    assert_eq!(fetched.stats.files, 1);
    assert_eq!(
        fs::read_to_string(fetched.rootfs_dir.join("bin/hello")).unwrap(),
        "#!/bin/sh\necho gzip-https-ok\n"
    );
}

#[test]
fn multi_arch_index_bearer_auth_and_blob_redirect_write_rootfs_oci_meta() {
    use alembic_egress_proxy::{
        AllowedTarget, DnsResolver, EgressPolicy, ProxyConfig, ProxyServer,
    };
    let reg = TestRegistry::start().unwrap();
    reg.enable_bearer_auth("auth.example", "tok-123");
    reg.enable_blob_redirect("cdn.example");

    let layer = write_ustar_archive(&[
        TarEntry {
            path: "bin".into(),
            mode: 0o755,
            kind: TarEntryKind::Dir,
        },
        TarEntry {
            path: "bin/app".into(),
            mode: 0o755,
            kind: TarEntryKind::File(b"#!/bin/sh\necho hi\n".to_vec()),
        },
    ])
    .unwrap();
    let cfg = OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["/bin/app".into()]),
            cmd: Some(vec!["--flag".into()]),
            env: Some(vec![
                "PATH=/usr/local/bin:/bin".into(),
                "CUSTOM=ok".into(),
                "HTTP_PROXY=http://evil.invalid".into(),
            ]),
            working_dir: Some("/opt/work".into()),
        }),
    };
    let published = reg
        .publish_image(
            "org/multi",
            "linux-amd64",
            &cfg,
            &[(OCI_LAYER_TAR_MEDIA_TYPE, layer)],
        )
        .unwrap();
    let oci_arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    reg.publish_index(
        "org/multi",
        "latest",
        &published.manifest_sha256,
        "linux",
        oci_arch,
    )
    .unwrap();

    // Proxy allowlisting registry + auth + CDN hosts (matches real Docker Hub/GHCR flow).
    let mut proxy_cfg = ProxyConfig::new(EgressPolicy {
        policy_id: "oci-multi".into(),
        allowed_targets: vec![
            AllowedTarget {
                host: "registry.example".into(),
                port: reg.port(),
                allow_connect: false,
                force_tls: false,
                auth_header: None,
            },
            AllowedTarget {
                host: "auth.example".into(),
                port: reg.port(),
                allow_connect: false,
                force_tls: false,
                auth_header: None,
            },
            AllowedTarget {
                host: "cdn.example".into(),
                port: reg.port(),
                allow_connect: false,
                force_tls: false,
                auth_header: None,
            },
        ],
    });
    proxy_cfg.allow_private_ips_for_test = true;
    let resolver: Arc<dyn DnsResolver> =
        Arc::new(|_h: &str, _p: u16| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_srv = Arc::new(ProxyServer::new(proxy_cfg, resolver));
    thread::spawn(move || {
        let _ = alembic_egress_proxy::serve_tcp(proxy_listener, proxy_srv);
    });

    let out = TempDir::new("oci-multi-auth");
    let opts = FetchOptions {
        proxy_url: Some(format!("http://{proxy_addr}")),
        allow_direct: false,
        timeout: std::time::Duration::from_secs(5),
        ..FetchOptions::default()
    };
    let res = fetch_oci_image(
        &reg.image_ref("registry.example", "org/multi", "latest"),
        out.path(),
        &opts,
    )
    .expect("index + bearer + redirect fetch must succeed");
    assert_eq!(res.meta.manifest_sha256, published.manifest_sha256);
    assert_eq!(res.meta.working_dir.as_deref(), Some("/opt/work"));
    assert!(res.meta.env.iter().all(|e| !e.starts_with("HTTP_PROXY=")));

    let rootfs_meta_raw = fs::read_to_string(res.rootfs_dir.join("etc/alembic/oci-meta.json"))
        .expect("rootfs etc/alembic/oci-meta.json must exist");
    let rootfs_meta: serde_json::Value = serde_json::from_str(&rootfs_meta_raw).unwrap();
    assert_eq!(rootfs_meta["working_dir"], "/opt/work");
    assert_eq!(rootfs_meta["argv"][0], "/bin/app");
    assert!(
        rootfs_meta["env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "CUSTOM=ok")
    );

    // Malicious env/working_dir rejected at pull time before committing.
    let bad_cfg = OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["/bin/app".into()]),
            cmd: None,
            env: Some(vec!["LD_PRELOAD=/evil.so".into()]),
            working_dir: None,
        }),
    };
    let l2 = write_ustar_archive(&[TarEntry {
        path: "bin/app".into(),
        mode: 0o755,
        kind: TarEntryKind::File(b"x".to_vec()),
    }])
    .unwrap();
    reg.publish_image(
        "org/evil",
        "v1",
        &bad_cfg,
        &[(OCI_LAYER_TAR_MEDIA_TYPE, l2)],
    )
    .unwrap();
    let bad_out = TempDir::new("oci-evil-meta");
    assert!(
        fetch_oci_image(
            &reg.image_ref("registry.example", "org/evil", "v1"),
            bad_out.path(),
            &opts,
        )
        .is_err()
    );
}

#[test]
fn cached_layer_chain_reuses_base_snapshot_with_zero_refetch() {
    use alembic_egress_proxy::{
        AllowedTarget, DnsResolver, EgressPolicy, ProxyConfig, ProxyServer,
    };
    use alembic_oci_fetcher::{FetcherBoxHost, FetcherBoxRunner, OciCacheStore, OciError};
    use alembic_vmm::{EgressVsockBridge, EphemeralResult};

    struct LocalDirectRunner {
        proxy_port: u16,
    }
    impl FetcherBoxRunner for LocalDirectRunner {
        fn prepare_run_dir(&self) -> Result<std::path::PathBuf, OciError> {
            let dir = std::env::temp_dir().join(format!(
                "oci-cache-run-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&dir)?;
            Ok(dir)
        }
        fn run_fetcher_box(
            &self,
            _run_dir: &Path,
            _state_branch_dir: &Path,
            _egress_bridge: &EgressVsockBridge,
            _image_ref: &str,
            _timeout: std::time::Duration,
        ) -> Result<EphemeralResult, OciError> {
            Err(OciError::InvalidConfig("unused".into()))
        }
        fn run_fetcher_box_with_args(
            &self,
            _run_dir: &Path,
            state_branch_dir: &Path,
            _egress_bridge: &EgressVsockBridge,
            image_ref: &str,
            extra_args: &[String],
            _timeout: std::time::Duration,
        ) -> Result<EphemeralResult, OciError> {
            let mut opts = FetchOptions {
                proxy_url: Some(format!("http://127.0.0.1:{}", self.proxy_port)),
                allow_direct: false,
                timeout: std::time::Duration::from_secs(5),
                ..FetchOptions::default()
            };
            let mut i = 0;
            while i < extra_args.len() {
                match extra_args[i].as_str() {
                    "--resolve-only" => {
                        opts.resolve_only = true;
                        i += 1;
                    }
                    "--layer-start" => {
                        opts.layer_start = extra_args[i + 1].parse().unwrap();
                        i += 2;
                    }
                    "--layer-end" => {
                        opts.layer_end = Some(extra_args[i + 1].parse().unwrap());
                        i += 2;
                    }
                    other => panic!("unexpected extra arg {other}"),
                }
            }
            fetch_oci_image(image_ref, state_branch_dir, &opts)?;
            Ok(EphemeralResult {
                exit_code: 0,
                serial_log: String::new(),
            })
        }
    }

    let reg = TestRegistry::start().unwrap();
    let base_layer = write_ustar_archive(&[TarEntry {
        path: "base.txt".into(),
        mode: 0o644,
        kind: TarEntryKind::File(b"shared-base\n".to_vec()),
    }])
    .unwrap();
    let layer_a = write_ustar_archive(&[TarEntry {
        path: "a.txt".into(),
        mode: 0o644,
        kind: TarEntryKind::File(b"img-a\n".to_vec()),
    }])
    .unwrap();
    let layer_b = write_ustar_archive(&[TarEntry {
        path: "b.txt".into(),
        mode: 0o644,
        kind: TarEntryKind::File(b"img-b\n".to_vec()),
    }])
    .unwrap();
    let cfg_a = OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["/bin/sh".into()]),
            cmd: None,
            env: Some(vec!["IMG=a".into()]),
            working_dir: None,
        }),
    };
    let cfg_b = OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["/bin/sh".into()]),
            cmd: None,
            env: Some(vec!["IMG=b".into()]),
            working_dir: None,
        }),
    };
    let pub_a = reg
        .publish_image(
            "org/app",
            "a",
            &cfg_a,
            &[
                (OCI_LAYER_TAR_MEDIA_TYPE, base_layer.clone()),
                (OCI_LAYER_TAR_MEDIA_TYPE, layer_a),
            ],
        )
        .unwrap();
    let pub_b = reg
        .publish_image(
            "org/app",
            "b",
            &cfg_b,
            &[
                (OCI_LAYER_TAR_MEDIA_TYPE, base_layer),
                (OCI_LAYER_TAR_MEDIA_TYPE, layer_b),
            ],
        )
        .unwrap();
    let l0_digest = &pub_a.layer_digests[0];
    assert_eq!(l0_digest, &pub_b.layer_digests[0]);

    let mut proxy_cfg = ProxyConfig::new(EgressPolicy {
        policy_id: "oci-cache-test".into(),
        allowed_targets: vec![AllowedTarget {
            host: "registry.example".into(),
            port: reg.port(),
            allow_connect: false,
            force_tls: false,
            auth_header: None,
        }],
    });
    proxy_cfg.allow_private_ips_for_test = true;
    let resolver: Arc<dyn DnsResolver> =
        Arc::new(|_h: &str, _p: u16| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_srv = Arc::new(ProxyServer::new(proxy_cfg, resolver));
    thread::spawn(move || {
        let _ = alembic_egress_proxy::serve_tcp(proxy_listener, proxy_srv);
    });

    let root = TempDir::new("oci-layer-cache");
    let mut state = StateManager::open(root.path().join("state"), DirCopyDriver).unwrap();
    state
        .init_volume("oci-cache", StateVolumeMode::Branchable)
        .unwrap();
    let mut policy = HostPolicy::default();
    policy
        .upsert_volume(VolumeSpec {
            id: "oci-cache".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Untrusted,
        })
        .unwrap();
    let cache = OciCacheStore::new(root.path().join("oci/cache.json"));
    let host = FetcherBoxHost::default();
    let runner = LocalDirectRunner { proxy_port };

    // Pull image A: cold miss, fetches L0 once and La once.
    let res_a = host
        .pull_cached_oci_via_microvm(
            &mut state,
            &runner,
            &PullCachedOciReq {
                host_policy: &policy,
                cache: &cache,
                alias: "app-a",
                image_ref: &reg.image_ref("registry.example", "org/app", "a"),
                cache_volume: "oci-cache",
                policy_id: "oci-registry",
            },
        )
        .unwrap();
    assert_eq!(res_a.cached_layers_reused, 0);
    assert_eq!(reg.blob_fetch_count(l0_digest), 1);
    assert!(res_a.image.rootfs_dir.join("base.txt").is_file());
    assert!(res_a.image.rootfs_dir.join("a.txt").is_file());

    // Pull image B sharing L0: MUST reuse L0 snapshot with ZERO refetch of L0!
    let res_b = host
        .pull_cached_oci_via_microvm(
            &mut state,
            &runner,
            &PullCachedOciReq {
                host_policy: &policy,
                cache: &cache,
                alias: "app-b",
                image_ref: &reg.image_ref("registry.example", "org/app", "b"),
                cache_volume: "oci-cache",
                policy_id: "oci-registry",
            },
        )
        .unwrap();
    assert_eq!(res_b.cached_layers_reused, 1);
    assert_eq!(
        reg.blob_fetch_count(l0_digest),
        1,
        "L0 must not be refetched"
    );
    assert!(res_b.image.rootfs_dir.join("base.txt").is_file());
    assert!(res_b.image.rootfs_dir.join("b.txt").is_file());
    assert!(!res_b.image.rootfs_dir.join("a.txt").exists());

    // Pulling image B again is a full cache hit (0 extra fetches).
    let res_b2 = host
        .pull_cached_oci_via_microvm(
            &mut state,
            &runner,
            &PullCachedOciReq {
                host_policy: &policy,
                cache: &cache,
                alias: "app-b-alias",
                image_ref: &reg.image_ref("registry.example", "org/app", "b"),
                cache_volume: "oci-cache",
                policy_id: "oci-registry",
            },
        )
        .unwrap();
    assert_eq!(res_b2.cached_layers_reused, 2);
    assert_eq!(reg.blob_fetch_count(l0_digest), 1);

    // Survives cleanup_uncommitted() (daemon restart).
    state.cleanup_uncommitted().unwrap();
    assert!(res_a.image.rootfs_dir.join("base.txt").is_file());
    assert!(res_b.image.rootfs_dir.join("b.txt").is_file());

    // Removing app-a prunes app-a's leaf snapshot while keeping shared L0 and app-b alive.
    let rm_a = cache.remove_image_and_gc(&mut state, "app-a").unwrap();
    assert!(rm_a.removed);
    assert!(rm_a.pruned_snapshots.contains(&res_a.image.snapshot_id));
    assert!(res_b.image.rootfs_dir.join("base.txt").is_file());
    assert!(res_b.image.rootfs_dir.join("b.txt").is_file());

    // Removing app-b (while alias app-b-alias still points to the same snapshot) keeps snapshot alive.
    let rm_b = cache.remove_image_and_gc(&mut state, "app-b").unwrap();
    assert!(rm_b.removed);
    assert!(rm_b.pruned_snapshots.is_empty());
    assert!(res_b.image.rootfs_dir.join("b.txt").is_file());

    // Removing the last alias prunes both the leaf snapshot and the now-unreferenced L0 snapshot.
    let rm_b2 = cache
        .remove_image_and_gc(&mut state, "app-b-alias")
        .unwrap();
    assert!(rm_b2.removed);
    assert!(rm_b2.pruned_snapshots.contains(&res_b.image.snapshot_id));
    assert!(
        rm_b2.pruned_snapshots.len() >= 2,
        "expected both leaf and shared L0 snapshots pruned, got {:?}",
        rm_b2.pruned_snapshots
    );
    assert!(!res_b.image.rootfs_dir.exists());

    // Removing a missing alias is a clean no-op.
    let rm_missing = cache.remove_image_and_gc(&mut state, "missing").unwrap();
    assert!(!rm_missing.removed);
    assert!(rm_missing.pruned_snapshots.is_empty());

    // Pre-existing unindexed `oci-chain-<c0[..16]>` snapshot (simulating a crash between
    // seal_branch_retained and cache.json update) must not brick a subsequent pull.
    let chain0 = alembic_oci_fetcher::compute_chain_ids(&[l0_digest.to_string()]);
    let collided_snap = format!("oci-chain-{}", &chain0[0][..16]);
    let vol_head = state
        .status()
        .unwrap()
        .volumes
        .into_iter()
        .find(|v| v.name == "oci-cache")
        .unwrap()
        .head;
    state
        .branch_rw("oci-cache", &vol_head, "crash-b0")
        .unwrap();
    state
        .seal_branch_retained("crash-b0", &collided_snap)
        .unwrap();
    let res_retry = host
        .pull_cached_oci_via_microvm(
            &mut state,
            &runner,
            &PullCachedOciReq {
                host_policy: &policy,
                cache: &cache,
                alias: "app-retry",
                image_ref: &reg.image_ref("registry.example", "org/app", "a"),
                cache_volume: "oci-cache",
                policy_id: "oci-registry",
            },
        )
        .unwrap();
    assert!(res_retry.image.rootfs_dir.join("base.txt").is_file());

    // Removing an image whose snapshot is pinned by an active branch must preserve the
    // chain entry in cache.json so later GC can reclaim it once unpinned.
    state
        .branch_rw("oci-cache", &res_retry.image.snapshot_id, "pin-branch")
        .unwrap();
    let rm_pinned = cache.remove_image_and_gc(&mut state, "app-retry").unwrap();
    assert!(rm_pinned.removed);
    assert!(
        !rm_pinned
            .pruned_snapshots
            .contains(&res_retry.image.snapshot_id)
    );
    let cache_raw = fs::read_to_string(root.0.join("oci/cache.json")).unwrap();
    assert!(
        cache_raw.contains(&res_retry.image.snapshot_id),
        "cache.json must keep pinned snapshot tracked for later GC: {cache_raw}"
    );
    state.discard_branch("pin-branch").unwrap();
}

#[test]
fn concurrent_pulls_sharing_layer_zero_serialize_via_pull_lock() {
    use alembic_egress_proxy::{
        AllowedTarget, DnsResolver, EgressPolicy, ProxyConfig, ProxyServer,
    };
    use alembic_oci_fetcher::{FetcherBoxHost, FetcherBoxRunner, OciCacheStore, OciError};
    use alembic_vmm::{EgressVsockBridge, EphemeralResult};

    struct LocalDirectRunner {
        proxy_port: u16,
    }
    impl FetcherBoxRunner for LocalDirectRunner {
        fn prepare_run_dir(&self) -> Result<std::path::PathBuf, OciError> {
            let dir = std::env::temp_dir().join(format!(
                "oci-conc-run-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&dir)?;
            Ok(dir)
        }
        fn run_fetcher_box(
            &self,
            _run_dir: &Path,
            _state_branch_dir: &Path,
            _egress_bridge: &EgressVsockBridge,
            _image_ref: &str,
            _timeout: std::time::Duration,
        ) -> Result<EphemeralResult, OciError> {
            Err(OciError::InvalidConfig("unused".into()))
        }
        fn run_fetcher_box_with_args(
            &self,
            _run_dir: &Path,
            state_branch_dir: &Path,
            _egress_bridge: &EgressVsockBridge,
            image_ref: &str,
            extra_args: &[String],
            _timeout: std::time::Duration,
        ) -> Result<EphemeralResult, OciError> {
            let mut opts = FetchOptions {
                proxy_url: Some(format!("http://127.0.0.1:{}", self.proxy_port)),
                allow_direct: false,
                timeout: std::time::Duration::from_secs(5),
                ..FetchOptions::default()
            };
            let mut i = 0;
            while i < extra_args.len() {
                match extra_args[i].as_str() {
                    "--resolve-only" => {
                        opts.resolve_only = true;
                        i += 1;
                    }
                    "--layer-start" => {
                        opts.layer_start = extra_args[i + 1].parse().unwrap();
                        i += 2;
                    }
                    "--layer-end" => {
                        opts.layer_end = Some(extra_args[i + 1].parse().unwrap());
                        i += 2;
                    }
                    other => panic!("unexpected extra arg {other}"),
                }
            }
            fetch_oci_image(image_ref, state_branch_dir, &opts)?;
            Ok(EphemeralResult {
                exit_code: 0,
                serial_log: String::new(),
            })
        }
    }

    let root = TempDir::new("oci-concurrent-pull");
    let reg = TestRegistry::start().unwrap();
    let l0 = write_ustar_archive(&[TarEntry {
        path: "base.txt".into(),
        mode: 0o644,
        kind: TarEntryKind::File(b"shared-l0".to_vec()),
    }])
    .unwrap();
    let la = write_ustar_archive(&[TarEntry {
        path: "a.txt".into(),
        mode: 0o644,
        kind: TarEntryKind::File(b"img-a".to_vec()),
    }])
    .unwrap();
    let lb = write_ustar_archive(&[TarEntry {
        path: "b.txt".into(),
        mode: 0o644,
        kind: TarEntryKind::File(b"img-b".to_vec()),
    }])
    .unwrap();
    let cfg = OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["/bin/true".into()]),
            cmd: None,
            env: None,
            working_dir: None,
        }),
    };
    reg.publish_image(
        "org/app",
        "a",
        &cfg,
        &[
            (OCI_LAYER_TAR_MEDIA_TYPE, l0.clone()),
            (OCI_LAYER_TAR_MEDIA_TYPE, la),
        ],
    )
    .unwrap();
    reg.publish_image(
        "org/app",
        "b",
        &cfg,
        &[
            (OCI_LAYER_TAR_MEDIA_TYPE, l0),
            (OCI_LAYER_TAR_MEDIA_TYPE, lb),
        ],
    )
    .unwrap();

    let mut proxy_cfg = ProxyConfig::new(EgressPolicy {
        policy_id: "oci-conc-test".into(),
        allowed_targets: vec![AllowedTarget {
            host: "registry.example".into(),
            port: reg.port(),
            allow_connect: false,
            force_tls: false,
            auth_header: None,
        }],
    });
    proxy_cfg.allow_private_ips_for_test = true;
    let resolver: Arc<dyn DnsResolver> =
        Arc::new(|_h: &str, _p: u16| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_srv = Arc::new(ProxyServer::new(proxy_cfg, resolver));
    thread::spawn(move || {
        let _ = alembic_egress_proxy::serve_tcp(proxy_listener, proxy_srv);
    });

    let state_root = root.path().join("state");
    let mut state = StateManager::open(&state_root, DirCopyDriver).unwrap();
    state
        .init_volume("oci-cache", StateVolumeMode::Branchable)
        .unwrap();
    let mut policy = HostPolicy::default();
    policy
        .upsert_volume(VolumeSpec {
            id: "oci-cache".into(),
            mode: GateVolumeMode::Branchable,
            sensitivity: Sensitivity::Public,
            integrity: Integrity::Untrusted,
        })
        .unwrap();
    let cache = OciCacheStore::new(root.path().join("oci/cache.json"));

    let mut handles = Vec::new();
    for (alias, tag) in [("app-a", "a"), ("app-b", "b")] {
        let state_root = state_root.clone();
        let policy = policy.clone();
        let cache = cache.clone();
        let image_ref = reg.image_ref("registry.example", "org/app", tag);
        handles.push(std::thread::spawn(move || {
            let mut st = StateManager::open(&state_root, DirCopyDriver).unwrap();
            let host = FetcherBoxHost::default();
            let runner = LocalDirectRunner { proxy_port };
            host.pull_cached_oci_via_microvm(
                &mut st,
                &runner,
                &PullCachedOciReq {
                    host_policy: &policy,
                    cache: &cache,
                    alias,
                    image_ref: &image_ref,
                    cache_volume: "oci-cache",
                    policy_id: "oci-registry",
                },
            )
            .unwrap()
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.len(), 2);
    assert_eq!(
        results
            .iter()
            .filter(|r| r.cached_layers_reused == 1)
            .count(),
        1,
        "exactly one concurrent pull should reuse shared L0"
    );
}

#[test]
fn bearer_token_refreshes_once_on_mid_pull_401_and_stops_on_permanent_401() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let token_calls = Arc::new(AtomicUsize::new(0));
    let layer1_calls = Arc::new(AtomicUsize::new(0));
    let tc = Arc::clone(&token_calls);
    let lc = Arc::clone(&layer1_calls);

    let l0 = write_ustar_archive(&[TarEntry {
        path: "l0.txt".into(),
        mode: 0o644,
        kind: TarEntryKind::File(b"layer-zero".to_vec()),
    }])
    .unwrap();
    let l1 = write_ustar_archive(&[TarEntry {
        path: "l1.txt".into(),
        mode: 0o644,
        kind: TarEntryKind::File(b"layer-one".to_vec()),
    }])
    .unwrap();
    let cfg_bytes = serde_json::to_vec(&OciImageConfig {
        config: Some(OciContainerConfig {
            entrypoint: Some(vec!["/bin/true".into()]),
            cmd: None,
            env: None,
            working_dir: None,
        }),
    })
    .unwrap();
    let l0_dig = format!("sha256:{}", alembic_oci_fetcher::sha256_bytes(&l0));
    let l1_dig = format!("sha256:{}", alembic_oci_fetcher::sha256_bytes(&l1));
    let cfg_dig = format!("sha256:{}", alembic_oci_fetcher::sha256_bytes(&cfg_bytes));
    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_dig,
            "size": cfg_bytes.len(),
        },
        "layers": [
            { "mediaType": OCI_LAYER_TAR_MEDIA_TYPE, "digest": l0_dig, "size": l0.len() },
            { "mediaType": OCI_LAYER_TAR_MEDIA_TYPE, "digest": l1_dig, "size": l1.len() },
        ]
    }))
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let l0_path = format!("/v2/org/auth/blobs/{l0_dig}");
    let l1_path = format!("/v2/org/auth/blobs/{l1_dig}");
    let cfg_path = format!("/v2/org/auth/blobs/{cfg_dig}");
    let perm_path = "/v2/org/perm/manifests/v1".to_string();

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let first_line = req.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("");
            let auth_hdr = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .unwrap_or("");
            let challenge = format!(
                "Bearer realm=\"http://127.0.0.1:{port}/token\",service=\"reg\",scope=\"pull\""
            );

            let (status, ctype, body, extra_hdr): (&str, &str, Vec<u8>, String) =
                if path.starts_with("/token") {
                    let seq = tc.fetch_add(1, Ordering::SeqCst) + 1;
                    let b = format!(r#"{{"token":"tok-{seq}"}}"#).into_bytes();
                    ("200 OK", "application/json", b, String::new())
                } else if path == perm_path {
                    (
                        "401 Unauthorized",
                        "text/plain",
                        b"denied".to_vec(),
                        format!("WWW-Authenticate: {challenge}\r\n"),
                    )
                } else if path == "/v2/org/auth/manifests/v1" {
                    if auth_hdr.contains("Bearer tok-1") || auth_hdr.contains("Bearer tok-2") {
                        (
                            "200 OK",
                            "application/vnd.oci.image.manifest.v1+json",
                            manifest_bytes.clone(),
                            String::new(),
                        )
                    } else {
                        (
                            "401 Unauthorized",
                            "text/plain",
                            b"need token".to_vec(),
                            format!("WWW-Authenticate: {challenge}\r\n"),
                        )
                    }
                } else if path == cfg_path {
                    (
                        "200 OK",
                        "application/octet-stream",
                        cfg_bytes.clone(),
                        String::new(),
                    )
                } else if path == l0_path {
                    (
                        "200 OK",
                        "application/octet-stream",
                        l0.clone(),
                        String::new(),
                    )
                } else if path == l1_path {
                    let attempt = lc.fetch_add(1, Ordering::SeqCst) + 1;
                    if attempt == 1 && auth_hdr.contains("Bearer tok-1") {
                        // Simulate token expiry right before layer 1.
                        (
                            "401 Unauthorized",
                            "text/plain",
                            b"expired".to_vec(),
                            format!("WWW-Authenticate: {challenge}\r\n"),
                        )
                    } else if auth_hdr.contains("Bearer tok-2") {
                        (
                            "200 OK",
                            "application/octet-stream",
                            l1.clone(),
                            String::new(),
                        )
                    } else {
                        (
                            "401 Unauthorized",
                            "text/plain",
                            b"bad token".to_vec(),
                            String::new(),
                        )
                    }
                } else {
                    (
                        "404 Not Found",
                        "text/plain",
                        b"not found".to_vec(),
                        String::new(),
                    )
                };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(&body);
        }
    });

    let root = TempDir::new("oci-bearer-refresh");
    let opts = FetchOptions {
        allow_direct: true,
        ..FetchOptions::default()
    };
    let img_ref = format!("http://127.0.0.1:{port}/org/auth:v1");
    let fetched = fetch_oci_image(&img_ref, root.path(), &opts).unwrap();
    assert!(fetched.rootfs_dir.join("l0.txt").is_file());
    assert!(fetched.rootfs_dir.join("l1.txt").is_file());
    assert_eq!(
        token_calls.load(Ordering::SeqCst),
        2,
        "must refresh token once"
    );
    assert_eq!(layer1_calls.load(Ordering::SeqCst), 2);

    // Permanent 401 must fail cleanly after exactly 1 refresh attempt (no loop).
    let before = token_calls.load(Ordering::SeqCst);
    let perm_ref = format!("http://127.0.0.1:{port}/org/perm:v1");
    let err = fetch_oci_image(&perm_ref, &root.path().join("perm"), &opts).unwrap_err();
    assert!(matches!(err, OciError::Http { status: 401, .. }));
    assert_eq!(token_calls.load(Ordering::SeqCst) - before, 1);
}
