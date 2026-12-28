//! Minimal HTTP/1.1 OCI Distribution v2 client and rootfs preparer for `alembic-guest-shim`.
//!
//! Designed to run inside an isolated zero-NIC Fetcher Box microVM talking through
//! `HTTP_PROXY` (`alembic-guest-shim` -> `AF_VSOCK` -> host `egress-proxy`), or directly over
//! HTTP when explicitly configured for local testing.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use alembic_egress_proxy::build_tls_client_config;
use flate2::read::GzDecoder;
use http::StatusCode;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};

use crate::tar::{TarLimits, UnpackStats, unpack_oci_tar_with_limits};
use crate::{OciError, sha256_bytes};

#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o400000;

const ACCEPT_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_META_BODY_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

const GUEST_MOUNTPOINTS: &[&str] = &[
    "proc",
    "sys",
    "dev",
    "tmp",
    "var/lib/app",
    "run/alembic/secrets",
    "etc/alembic",
];

const DEFAULT_PASSWD: &str = "nobody:x:65534:65534:nobody:/tmp:/bin/sh\n";
const DEFAULT_HOSTS: &str = "127.0.0.1 localhost\n";

/// Parsed OCI image reference `<registry>/<repo>:<tag>` (or `<registry>/<repo>@<digest>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    pub raw: String,
    pub registry_host: String,
    pub registry_port: u16,
    pub repo: String,
    pub reference: String,
    pub use_https: bool,
}

impl ImageRef {
    pub fn parse(raw: &str) -> Result<Self, OciError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(OciError::InvalidRef(format!(
                "empty or whitespace/control characters in image ref {raw:?}"
            )));
        }

        let (explicit_https, without_scheme, default_port) =
            if let Some(after) = trimmed.strip_prefix("https://") {
                (true, after, 443u16)
            } else if let Some(after) = trimmed.strip_prefix("http://") {
                (false, after, 80u16)
            } else {
                (false, trimmed, 80u16)
            };

        let Some((registry_part, repo_and_ref)) = without_scheme.split_once('/') else {
            return Err(OciError::InvalidRef(format!(
                "image ref {raw:?} must include explicit <registry>/<repo>:<tag>"
            )));
        };

        let (registry_host, registry_port) = parse_host_port(registry_part, default_port)?;
        let use_https = explicit_https || registry_port == 443;
        if registry_host.is_empty() {
            return Err(OciError::InvalidRef(format!(
                "empty registry host in image ref {raw:?}"
            )));
        }

        let (repo, reference) = if let Some((r, digest)) = repo_and_ref.split_once('@') {
            (r, digest)
        } else if let Some((r, tag)) = repo_and_ref.rsplit_once(':') {
            (r, tag)
        } else {
            return Err(OciError::InvalidRef(format!(
                "image ref {raw:?} must include an explicit :<tag> or @<digest>"
            )));
        };

        if repo.is_empty()
            || repo.starts_with('/')
            || repo.ends_with('/')
            || repo.contains("..")
            || repo.contains("//")
            || !repo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        {
            return Err(OciError::InvalidRef(format!(
                "invalid OCI repository name {repo:?} in {raw:?}"
            )));
        }

        if reference.is_empty()
            || reference.contains('/')
            || reference.contains("..")
            || !reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(OciError::InvalidRef(format!(
                "invalid OCI tag/digest {reference:?} in {raw:?}"
            )));
        }

        Ok(Self {
            raw: trimmed.to_string(),
            registry_host,
            registry_port,
            repo: repo.to_string(),
            reference: reference.to_string(),
            use_https,
        })
    }

    pub fn authority(&self) -> String {
        let default_port = if self.use_https { 443 } else { 80 };
        if self.registry_port == default_port {
            self.registry_host.clone()
        } else {
            format!("{}:{}", self.registry_host, self.registry_port)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    pub media_type: String,
    pub digest: String,
    #[serde(default)]
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciManifest {
    #[serde(rename = "schemaVersion", default)]
    pub schema_version: u32,
    #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    pub config: OciDescriptor,
    pub layers: Vec<OciDescriptor>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OciContainerConfig {
    #[serde(
        rename = "Entrypoint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<Vec<String>>,
    #[serde(rename = "Env", default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Vec<String>>,
    #[serde(
        rename = "WorkingDir",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub working_dir: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OciImageConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<OciContainerConfig>,
}

/// Metadata written to `<out_dir>/oci-meta.json` alongside `<out_dir>/rootfs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciImageMeta {
    pub image_ref: String,
    pub manifest_sha256: String,
    pub config_digest: String,
    pub layer_digests: Vec<String>,
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FetchOptions {
    /// Explicit HTTP proxy URL (e.g. `http://127.0.0.1:3128`).
    pub proxy_url: Option<String>,
    /// Allow direct HTTP connection to the registry when `proxy_url` is `None`.
    /// Disabled by default so Fetcher Boxes fail closed if `HTTP_PROXY` is missing.
    pub allow_direct: bool,
    /// Optional argv override if the OCI image omits both `Entrypoint` and `Cmd`.
    pub argv_override: Option<Vec<String>>,
    /// Optional additional trusted CA bundle (PEM) for deterministic offline HTTPS tests.
    pub extra_ca_pem: Option<Vec<u8>>,
    pub timeout: Duration,
    pub limits: TarLimits,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            proxy_url: None,
            allow_direct: false,
            argv_override: None,
            extra_ca_pem: None,
            timeout: DEFAULT_HTTP_TIMEOUT,
            limits: TarLimits::default(),
        }
    }
}

impl FetchOptions {
    /// Reads `HTTPS_PROXY` / `HTTP_PROXY` and optional `ALEMBIC_EXTRA_CA_CERT` from env.
    pub fn from_env() -> Self {
        let proxy_url = std::env::var("HTTPS_PROXY")
            .ok()
            .or_else(|| std::env::var("https_proxy").ok())
            .or_else(|| std::env::var("HTTP_PROXY").ok())
            .or_else(|| std::env::var("http_proxy").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let extra_ca_pem = std::env::var_os("ALEMBIC_EXTRA_CA_CERT")
            .and_then(|p| fs::read(p).ok())
            .filter(|b| !b.is_empty());
        Self {
            proxy_url,
            extra_ca_pem,
            ..Self::default()
        }
    }

    /// Explicit direct HTTP mode for local/offline tests without a proxy.
    pub fn direct() -> Self {
        Self {
            proxy_url: None,
            allow_direct: true,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone)]
pub struct FetchResult {
    pub rootfs_dir: PathBuf,
    pub meta_path: PathBuf,
    pub meta: OciImageMeta,
    pub stats: UnpackStats,
}

/// Fetches an OCI image over HTTP/1.1 (via `HTTP_PROXY` or direct HTTP), verifies SHA-256 digests
/// on config and every layer BEFORE unpacking, unpacks layers safely into `<out_dir>/rootfs`,
/// prepares `alembic-guest-shim` mountpoints + `etc/alembic/argv`, and writes `<out_dir>/oci-meta.json`.
pub fn fetch_oci_image(
    image_ref_str: &str,
    out_dir: &Path,
    options: &FetchOptions,
) -> Result<FetchResult, OciError> {
    let image_ref = ImageRef::parse(image_ref_str)?;
    let transport = HttpTransport::from_options(&image_ref, options)?;

    // 1. Fetch and parse OCI image manifest.
    let manifest_path = format!("/v2/{}/manifests/{}", image_ref.repo, image_ref.reference);
    let manifest_bytes =
        transport.get(&manifest_path, Some(ACCEPT_MANIFEST), MAX_META_BODY_BYTES)?;
    let manifest_sha256 = sha256_bytes(&manifest_bytes);
    if let Some(expected_digest) = image_ref.reference.strip_prefix("sha256:")
        && manifest_sha256 != expected_digest
    {
        return Err(OciError::DigestMismatch {
            artifact: format!("manifest {}", image_ref.raw),
            expected: format!("sha256:{expected_digest}"),
            actual: format!("sha256:{manifest_sha256}"),
        });
    }
    let manifest: OciManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.layers.is_empty() {
        return Err(OciError::InvalidConfig(
            "OCI manifest contains zero layers".to_string(),
        ));
    }

    // 2. Fetch and verify OCI image config blob BEFORE using it.
    let config_digest = validate_digest_format(&manifest.config.digest)?;
    let config_path = format!("/v2/{}/blobs/{config_digest}", image_ref.repo);
    let config_bytes = transport.get(&config_path, None, MAX_META_BODY_BYTES)?;
    verify_sha256_digest("config blob", config_digest, &config_bytes)?;
    let image_config: OciImageConfig = serde_json::from_slice(&config_bytes)?;

    let container_cfg = image_config.config.unwrap_or_default();
    let argv = resolve_oci_argv(&container_cfg, options.argv_override.as_deref())?;
    let env = container_cfg.env.unwrap_or_default();
    let working_dir = container_cfg.working_dir.filter(|w| !w.trim().is_empty());

    // 3. Prepare clean `<out_dir>/rootfs` directory (wipe stale files from any prior fetch).
    fs::create_dir_all(out_dir)?;
    let rootfs_dir = out_dir.join("rootfs");
    match fs::symlink_metadata(&rootfs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(OciError::Tar(format!(
                    "output rootfs path {} is not a real directory",
                    rootfs_dir.display()
                )));
            }
            fs::remove_dir_all(&rootfs_dir)?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(OciError::Io(e)),
    }
    fs::create_dir(&rootfs_dir)?;

    // 4. Fetch, verify SHA-256, and safely unpack each layer in order.
    let mut cumulative_stats = UnpackStats::default();
    let mut layer_digests = Vec::with_capacity(manifest.layers.len());

    for (idx, layer) in manifest.layers.iter().enumerate() {
        let digest = validate_digest_format(&layer.digest)?;
        let blob_path = format!("/v2/{}/blobs/{digest}", image_ref.repo);
        let blob_bytes = transport.get(&blob_path, None, options.limits.max_bytes)?;
        verify_sha256_digest(&format!("layer[{idx}]"), digest, &blob_bytes)?;

        let remaining_files = options
            .limits
            .max_files
            .saturating_sub(cumulative_stats.total_entries());
        let remaining_bytes = options
            .limits
            .max_bytes
            .saturating_sub(cumulative_stats.bytes);
        let layer_limits = TarLimits {
            max_files: remaining_files,
            max_bytes: remaining_bytes,
            max_depth: options.limits.max_depth,
        };

        let is_gzip = layer.media_type.ends_with("+gzip")
            || layer.media_type.ends_with(".gzip")
            || (blob_bytes.len() >= 2 && blob_bytes[0] == 0x1f && blob_bytes[1] == 0x8b);

        let layer_stats = if is_gzip {
            unpack_gzip_tar_layer(&blob_bytes, &rootfs_dir, layer_limits)?
        } else {
            unpack_oci_tar_with_limits(io::Cursor::new(&blob_bytes), &rootfs_dir, layer_limits)?
        };
        cumulative_stats.merge(&layer_stats);
        layer_digests.push(digest.to_string());
    }

    // 5. Prepare unpacked rootfs for `alembic-guest-shim` (zero modifications to app binaries).
    prepare_guest_shim_rootfs(&rootfs_dir, &argv)?;

    // 6. Write `<out_dir>/oci-meta.json`.
    let meta = OciImageMeta {
        image_ref: image_ref.raw,
        manifest_sha256,
        config_digest: config_digest.to_string(),
        layer_digests,
        argv,
        env,
        working_dir,
    };
    let meta_path = out_dir.join("oci-meta.json");
    let mut meta_json = serde_json::to_vec_pretty(&meta)?;
    meta_json.push(b'\n');
    write_regular_file_no_follow(&meta_path, &meta_json, 0o644)?;

    Ok(FetchResult {
        rootfs_dir,
        meta_path,
        meta,
        stats: cumulative_stats,
    })
}

fn validate_digest_format(digest: &str) -> Result<&str, OciError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(OciError::DigestMismatch {
            artifact: "digest".to_string(),
            expected: "sha256:<64-hex>".to_string(),
            actual: digest.to_string(),
        });
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(OciError::DigestMismatch {
            artifact: "digest".to_string(),
            expected: "sha256:<64 lowercase hex>".to_string(),
            actual: digest.to_string(),
        });
    }
    Ok(digest)
}

pub fn verify_sha256_digest(
    artifact: &str,
    expected_digest: &str,
    bytes: &[u8],
) -> Result<(), OciError> {
    let expected = validate_digest_format(expected_digest)?;
    let expected_hex = &expected["sha256:".len()..];
    let actual_hex = sha256_bytes(bytes);
    if actual_hex != expected_hex {
        return Err(OciError::DigestMismatch {
            artifact: artifact.to_string(),
            expected: expected.to_string(),
            actual: format!("sha256:{actual_hex}"),
        });
    }
    Ok(())
}

fn resolve_oci_argv(
    cfg: &OciContainerConfig,
    override_argv: Option<&[String]>,
) -> Result<Vec<String>, OciError> {
    let mut argv = Vec::new();
    if let Some(ep) = &cfg.entrypoint {
        argv.extend(ep.iter().cloned());
    }
    if let Some(cmd) = &cfg.cmd {
        argv.extend(cmd.iter().cloned());
    }
    if argv.is_empty() {
        if let Some(custom) = override_argv
            && !custom.is_empty()
        {
            argv = custom.to_vec();
        } else {
            return Err(OciError::InvalidConfig(
                "OCI image config defines neither Entrypoint nor Cmd (and no argv override supplied)"
                    .to_string(),
            ));
        }
    }
    for arg in &argv {
        if arg.is_empty() || arg.contains(['\n', '\r', '\0']) {
            return Err(OciError::InvalidConfig(format!(
                "invalid OCI argv element {arg:?} (empty or contains newline/NUL)"
            )));
        }
    }
    Ok(argv)
}

fn prepare_guest_shim_rootfs(rootfs_dir: &Path, argv: &[String]) -> Result<(), OciError> {
    for rel in GUEST_MOUNTPOINTS {
        ensure_safe_dir_chain(rootfs_dir, rel)?;
    }

    let mut argv_content = String::new();
    for arg in argv {
        argv_content.push_str(arg);
        argv_content.push('\n');
    }
    let etc_alembic = ensure_safe_dir_chain(rootfs_dir, "etc/alembic")?;
    write_regular_file_no_follow(&etc_alembic.join("argv"), argv_content.as_bytes(), 0o644)?;

    let etc_dir = ensure_safe_dir_chain(rootfs_dir, "etc")?;
    let passwd_path = etc_dir.join("passwd");
    if matches!(fs::symlink_metadata(&passwd_path), Err(e) if e.kind() == ErrorKind::NotFound) {
        write_regular_file_no_follow(&passwd_path, DEFAULT_PASSWD.as_bytes(), 0o644)?;
    }

    let hosts_path = etc_dir.join("hosts");
    if matches!(fs::symlink_metadata(&hosts_path), Err(e) if e.kind() == ErrorKind::NotFound) {
        write_regular_file_no_follow(&hosts_path, DEFAULT_HOSTS.as_bytes(), 0o644)?;
    }
    Ok(())
}

fn ensure_safe_dir_chain(root: &Path, rel: &str) -> Result<PathBuf, OciError> {
    let mut cur = root.to_path_buf();
    for comp in rel.split('/').filter(|c| !c.is_empty()) {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(OciError::Tar(format!(
                        "refusing to prepare guest mountpoint through non-directory/symlink {}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
                fs::set_permissions(&cur, fs::Permissions::from_mode(0o755))?;
            }
            Err(e) => return Err(OciError::Io(e)),
        }
    }
    Ok(cur)
}

fn write_regular_file_no_follow(path: &Path, bytes: &[u8], mode: u32) -> Result<(), OciError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.file_type().is_dir() {
                return Err(OciError::Tar(format!(
                    "refusing to overwrite symlink or directory at {}",
                    path.display()
                )));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(OciError::Io(e)),
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(O_NOFOLLOW)
        .open(path)?;
    f.write_all(bytes)?;
    f.flush()?;
    Ok(())
}

fn unpack_gzip_tar_layer(
    gzip_bytes: &[u8],
    rootfs_dir: &Path,
    limits: TarLimits,
) -> Result<UnpackStats, OciError> {
    // Bound total decompressed bytes (including tar/PAX metadata headers) before entry parsing.
    let decompressed_cap = limits.max_bytes.saturating_mul(2).max(64 * 1024 * 1024);
    let decoder = GzDecoder::new(io::Cursor::new(gzip_bytes)).take(decompressed_cap);
    unpack_oci_tar_with_limits(decoder, rootfs_dir, limits)
}

// --- Audited HTTP/1.1 + HTTPS Transport (`httparse` + `http` + `rustls`) ---

struct HttpTransport {
    connect_host: String,
    connect_port: u16,
    target_host: String,
    target_port: u16,
    target_authority: String,
    use_proxy_form: bool,
    use_https: bool,
    extra_ca_pem: Option<Vec<u8>>,
    timeout: Duration,
}

impl HttpTransport {
    fn from_options(image_ref: &ImageRef, options: &FetchOptions) -> Result<Self, OciError> {
        let target_authority = image_ref.authority();
        if let Some(proxy_raw) = &options.proxy_url {
            let (proxy_host, proxy_port) = parse_proxy_url(proxy_raw)?;
            Ok(Self {
                connect_host: proxy_host,
                connect_port: proxy_port,
                target_host: image_ref.registry_host.clone(),
                target_port: image_ref.registry_port,
                target_authority,
                use_proxy_form: true,
                use_https: image_ref.use_https,
                extra_ca_pem: options.extra_ca_pem.clone(),
                timeout: options.timeout,
            })
        } else if options.allow_direct {
            Ok(Self {
                connect_host: image_ref.registry_host.clone(),
                connect_port: image_ref.registry_port,
                target_host: image_ref.registry_host.clone(),
                target_port: image_ref.registry_port,
                target_authority,
                use_proxy_form: false,
                use_https: image_ref.use_https,
                extra_ca_pem: options.extra_ca_pem.clone(),
                timeout: options.timeout,
            })
        } else {
            Err(OciError::InvalidConfig(
                "HTTP_PROXY is not set and direct registry access is disabled (fail closed)"
                    .to_string(),
            ))
        }
    }

    fn get(
        &self,
        path: &str,
        accept: Option<&str>,
        max_body_bytes: u64,
    ) -> Result<Vec<u8>, OciError> {
        let mut stream = TcpStream::connect((self.connect_host.as_str(), self.connect_port))
            .map_err(|e| OciError::Http {
                status: 0,
                message: format!("connect {}:{}: {e}", self.connect_host, self.connect_port),
            })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        if self.use_https {
            if self.use_proxy_form {
                let connect_req = format!(
                    "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
                    self.target_host, self.target_port, self.target_host, self.target_port
                );
                stream.write_all(connect_req.as_bytes())?;
                stream.flush()?;
                let (head, _) = read_response_head(&mut stream)?;
                let (status, status_line, _, _) = parse_response_head(&head)?;
                if status != StatusCode::OK {
                    return Err(OciError::Http {
                        status: status.as_u16(),
                        message: format!("proxy CONNECT failed: {status_line}"),
                    });
                }
            }
            let tls_cfg = build_tls_client_config(self.extra_ca_pem.as_deref())?;
            let server_name = ServerName::try_from(self.target_host.clone()).map_err(|_| {
                OciError::InvalidRef(format!("invalid TLS SNI {:?}", self.target_host))
            })?;
            let conn = ClientConnection::new(tls_cfg, server_name).map_err(|e| OciError::Http {
                status: 0,
                message: format!("TLS init failed: {e}"),
            })?;
            let mut tls_stream = StreamOwned::new(conn, stream);
            self.send_get(&mut tls_stream, path, accept, false, max_body_bytes)
        } else {
            self.send_get(
                &mut stream,
                path,
                accept,
                self.use_proxy_form,
                max_body_bytes,
            )
        }
    }

    fn send_get<S: Read + Write>(
        &self,
        stream: &mut S,
        path: &str,
        accept: Option<&str>,
        absolute_form: bool,
        max_body_bytes: u64,
    ) -> Result<Vec<u8>, OciError> {
        let request_target = if absolute_form {
            format!("http://{}{path}", self.target_authority)
        } else {
            path.to_string()
        };

        let mut req = format!(
            "GET {request_target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.target_authority
        );
        if let Some(acc) = accept {
            req.push_str(&format!("Accept: {acc}\r\n"));
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        read_http_response(stream, max_body_bytes)
    }
}

fn parse_proxy_url(raw: &str) -> Result<(String, u16), OciError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OciError::InvalidConfig("empty HTTP_PROXY URL".to_string()));
    }
    let rest = if let Some(after) = trimmed.strip_prefix("http://") {
        after
    } else if trimmed.starts_with("https://") {
        return Err(OciError::InvalidConfig(
            "https:// HTTP_PROXY is unsupported; use local http:// proxy".to_string(),
        ));
    } else if trimmed.contains("://") {
        return Err(OciError::InvalidConfig(format!(
            "unsupported proxy scheme in {raw:?}"
        )));
    } else {
        trimmed
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    parse_host_port(authority, 80)
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), OciError> {
    if authority.is_empty() || authority.contains(['@', '/', '\\', '?', '#', ' ', '\t']) {
        return Err(OciError::InvalidRef(format!(
            "invalid host:port authority {authority:?}"
        )));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| {
            OciError::InvalidRef(format!("invalid port in authority {authority:?}"))
        })?;
        if h.is_empty() || port == 0 {
            return Err(OciError::InvalidRef(format!(
                "invalid host or zero port in {authority:?}"
            )));
        }
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

fn read_response_head<R: Read>(reader: &mut R) -> Result<(Vec<u8>, Vec<u8>), OciError> {
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let tail = head.split_off(pos + 4);
            return Ok((head, tail));
        }
        if head.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(OciError::Http {
                status: 0,
                message: "HTTP response headers exceed 64 KiB".to_string(),
            });
        }
        let cap = (MAX_HTTP_HEADER_BYTES - head.len()).min(chunk.len());
        match reader.read(&mut chunk[..cap]) {
            Ok(0) => {
                return Err(OciError::Http {
                    status: 0,
                    message: "unexpected EOF reading HTTP response headers".to_string(),
                });
            }
            Ok(n) => head.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(OciError::Io(e)),
        }
    }
}

fn parse_response_head(head: &[u8]) -> Result<(StatusCode, String, Option<u64>, bool), OciError> {
    if head.contains(&0) {
        return Err(OciError::Http {
            status: 0,
            message: "NUL byte in HTTP response headers".to_string(),
        });
    }
    for (i, &b) in head.iter().enumerate() {
        if b == b'\n' && (i == 0 || head[i - 1] != b'\r') {
            return Err(OciError::Http {
                status: 0,
                message: "bare LF in HTTP response headers".to_string(),
            });
        }
        if b == b'\r' && head.get(i + 1) != Some(&b'\n') {
            return Err(OciError::Http {
                status: 0,
                message: "bare CR in HTTP response headers".to_string(),
            });
        }
    }
    let mut hdr_buf = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut hdr_buf);
    let parsed_len = match resp.parse(head).map_err(|e| OciError::Http {
        status: 0,
        message: format!("malformed HTTP response: {e}"),
    })? {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => {
            return Err(OciError::Http {
                status: 0,
                message: "incomplete HTTP response headers".to_string(),
            });
        }
    };
    if parsed_len != head.len() {
        return Err(OciError::Http {
            status: 0,
            message: "trailing bytes in HTTP response head".to_string(),
        });
    }
    let version = resp.version.unwrap_or(1);
    let raw_code = resp.code.ok_or_else(|| OciError::Http {
        status: 0,
        message: "missing HTTP status code".to_string(),
    })?;
    let status = StatusCode::from_u16(raw_code).map_err(|_| OciError::Http {
        status: 0,
        message: format!("invalid HTTP status code {raw_code}"),
    })?;
    let reason = resp
        .reason
        .unwrap_or_else(|| status.canonical_reason().unwrap_or(""));
    if reason
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0x7f || (b < 0x20 && b != b'\t'))
    {
        return Err(OciError::Http {
            status: status.as_u16(),
            message: "control character in HTTP status reason".to_string(),
        });
    }
    let status_line = format!("HTTP/1.{version} {} {reason}", status.as_u16());

    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    for h in resp.headers {
        let val = std::str::from_utf8(h.value)
            .map_err(|_| OciError::Http {
                status: status.as_u16(),
                message: "non-UTF-8 HTTP response header value".to_string(),
            })?
            .trim();
        if h.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(OciError::Http {
                    status: status.as_u16(),
                    message: "duplicate Content-Length header".to_string(),
                });
            }
            let cl = val.parse::<u64>().map_err(|_| OciError::Http {
                status: status.as_u16(),
                message: format!("invalid Content-Length {val:?}"),
            })?;
            content_length = Some(cl);
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if is_chunked || !val.eq_ignore_ascii_case("chunked") {
                return Err(OciError::Http {
                    status: status.as_u16(),
                    message: format!("unsupported Transfer-Encoding {val:?}"),
                });
            }
            is_chunked = true;
        }
    }
    if is_chunked && content_length.is_some() {
        return Err(OciError::Http {
            status: status.as_u16(),
            message: "conflicting Content-Length and Transfer-Encoding headers".to_string(),
        });
    }
    Ok((status, status_line, content_length, is_chunked))
}

fn read_http_response<R: Read>(reader: &mut R, max_body_bytes: u64) -> Result<Vec<u8>, OciError> {
    let (head, leftover) = read_response_head(reader)?;
    let (status_code, status_line, content_length, is_chunked) = parse_response_head(&head)?;
    let status = status_code.as_u16();

    if status != 200 {
        let preview = String::from_utf8_lossy(&leftover[..leftover.len().min(256)]).into_owned();
        return Err(OciError::Http {
            status,
            message: if preview.is_empty() {
                status_line.to_string()
            } else {
                format!("{status_line}: {}", preview.trim())
            },
        });
    }

    let mut combined = io::Cursor::new(leftover).chain(reader);
    if is_chunked {
        read_chunked_body(&mut combined, max_body_bytes)
    } else if let Some(cl) = content_length {
        if cl > max_body_bytes {
            return Err(OciError::Http {
                status,
                message: format!("response Content-Length {cl} exceeds limit {max_body_bytes}"),
            });
        }
        let mut body = vec![0u8; cl as usize];
        combined.read_exact(&mut body).map_err(|e| OciError::Http {
            status,
            message: format!("truncated HTTP response body: {e}"),
        })?;
        Ok(body)
    } else {
        let mut body = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match combined.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if body.len() as u64 + n as u64 > max_body_bytes {
                        return Err(OciError::Http {
                            status,
                            message: format!("HTTP response body exceeds limit {max_body_bytes}"),
                        });
                    }
                    body.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(OciError::Io(e)),
            }
        }
        Ok(body)
    }
}

fn read_chunked_body<R: Read>(reader: &mut R, max_body_bytes: u64) -> Result<Vec<u8>, OciError> {
    let mut out = Vec::new();
    loop {
        let size_line = read_crlf_line(reader, 128)?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| OciError::Http {
            status: 200,
            message: format!("invalid chunked size {size_line:?}"),
        })?;
        if chunk_len == 0 {
            break;
        }
        if out.len() as u64 + chunk_len as u64 > max_body_bytes {
            return Err(OciError::Http {
                status: 200,
                message: format!("chunked response exceeds limit {max_body_bytes}"),
            });
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..])?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if crlf != *b"\r\n" {
            return Err(OciError::Http {
                status: 200,
                message: "missing CRLF after chunk payload".to_string(),
            });
        }
    }
    Ok(out)
}

fn read_crlf_line<R: Read>(reader: &mut R, max_len: usize) -> Result<String, OciError> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if buf.len() >= max_len {
            return Err(OciError::Http {
                status: 200,
                message: "chunk header line too long".to_string(),
            });
        }
        reader.read_exact(&mut byte)?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n") {
            buf.truncate(buf.len() - 2);
            return String::from_utf8(buf).map_err(|_| OciError::Http {
                status: 200,
                message: "non-UTF-8 chunk header line".to_string(),
            });
        }
    }
}
