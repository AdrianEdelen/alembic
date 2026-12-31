//! Minimal HTTP/1.1 OCI Distribution v2 client and rootfs preparer for `alembic-guest-shim`.
//!
//! Designed to run inside an isolated zero-NIC Fetcher Box microVM talking through
//! `HTTP_PROXY` (`alembic-guest-shim` -> `AF_VSOCK` -> host `egress-proxy`), or directly over
//! HTTP when explicitly configured for local testing.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use alembic_egress_proxy::build_tls_client_config;
use alembic_gatekeeper::persist::{O_NOFOLLOW, encode_hex};
use flate2::read::GzDecoder;
use http::StatusCode;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::tar::{TarLimits, UnpackStats, unpack_oci_tar_with_limits};
use crate::{OciError, sha256_bytes};

const ACCEPT_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_META_BODY_BYTES: u64 = 4 * 1024 * 1024;
const STREAM_IO_BUF_BYTES: usize = 64 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ENV_VARS: usize = 128;
const MAX_ENV_ENTRY_BYTES: usize = 4096;
const BLOCKED_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_LIBRARY_PATH",
    "GLIBC_TUNABLES",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "PROMPT_COMMAND",
    "GCONV_PATH",
    "IFS",
    "BASH_ENV",
    "ENV",
];
const PROXY_ENV_KEYS: &[&str] = &["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"];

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

        let (explicit_https, explicit_http, without_scheme, default_port) =
            if let Some(after) = trimmed.strip_prefix("https://") {
                (true, false, after, 443u16)
            } else if let Some(after) = trimmed.strip_prefix("http://") {
                (false, true, after, 80u16)
            } else {
                (false, false, trimmed, 443u16)
            };

        let Some((registry_part, repo_and_ref)) = without_scheme.split_once('/') else {
            return Err(OciError::InvalidRef(format!(
                "image ref {raw:?} must include explicit <registry>/<repo>:<tag>"
            )));
        };

        let (registry_host, registry_port) = parse_host_port(registry_part, default_port)?;
        let use_https = explicit_https || (!explicit_http && registry_port == 443);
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OciPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OciIndexEntry {
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OciIndex {
    manifests: Vec<OciIndexEntry>,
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
#[serde(deny_unknown_fields)]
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
    /// Fetch and verify manifest + config only, writing `<out_dir>/resolved-manifest.json`.
    pub resolve_only: bool,
    /// First layer index (inclusive) to unpack. When `> 0`, `<out_dir>/rootfs` must already exist.
    pub layer_start: usize,
    /// Optional exclusive end layer index (defaults to all layers).
    pub layer_end: Option<usize>,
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
            resolve_only: false,
            layer_start: 0,
            layer_end: None,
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

    // 1. Fetch and parse OCI image manifest (resolving multi-arch index/manifest-list if returned).
    let manifest_path = format!("/v2/{}/manifests/{}", image_ref.repo, image_ref.reference);
    let raw_manifest_bytes =
        transport.get(&manifest_path, Some(ACCEPT_MANIFEST), MAX_META_BODY_BYTES)?;
    let raw_manifest_sha256 = sha256_bytes(&raw_manifest_bytes);
    if let Some(expected_digest) = image_ref.reference.strip_prefix("sha256:")
        && raw_manifest_sha256 != expected_digest
    {
        return Err(OciError::DigestMismatch {
            artifact: format!("manifest {}", image_ref.raw),
            expected: format!("sha256:{expected_digest}"),
            actual: format!("sha256:{raw_manifest_sha256}"),
        });
    }
    let (manifest_bytes, manifest_sha256) = resolve_single_manifest(
        &transport,
        &image_ref.repo,
        raw_manifest_bytes,
        raw_manifest_sha256,
    )?;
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
    let env = sanitize_oci_env(container_cfg.env.unwrap_or_default())?;
    let working_dir = container_cfg.working_dir.filter(|w| !w.trim().is_empty());
    if let Some(wd) = working_dir.as_deref() {
        validate_oci_working_dir(wd)?;
    }

    let all_layer_digests: Vec<String> = manifest
        .layers
        .iter()
        .map(|l| validate_digest_format(&l.digest).map(str::to_string))
        .collect::<Result<Vec<_>, _>>()?;

    fs::create_dir_all(out_dir)?;
    let rootfs_dir = out_dir.join("rootfs");

    if options.resolve_only {
        let meta = OciImageMeta {
            image_ref: image_ref.raw,
            manifest_sha256,
            config_digest: config_digest.to_string(),
            layer_digests: all_layer_digests,
            argv,
            env,
            working_dir,
        };
        let meta_path = out_dir.join("resolved-manifest.json");
        let mut meta_json = serde_json::to_vec_pretty(&meta)?;
        meta_json.push(b'\n');
        write_regular_file_no_follow(&meta_path, &meta_json, 0o644)?;
        return Ok(FetchResult {
            rootfs_dir,
            meta_path,
            meta,
            stats: UnpackStats::default(),
        });
    }

    let total_layers = manifest.layers.len();
    let layer_start = options.layer_start;
    let layer_end = options.layer_end.unwrap_or(total_layers).min(total_layers);
    if layer_start > layer_end || layer_start >= total_layers {
        return Err(OciError::InvalidConfig(format!(
            "invalid layer range {layer_start}..{layer_end} for {total_layers} layers"
        )));
    }

    // 3. Prepare `<out_dir>/rootfs` directory (wipe stale files only when starting at layer 0).
    if layer_start == 0 {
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
    } else {
        let meta = fs::symlink_metadata(&rootfs_dir).map_err(|e| {
            OciError::InvalidConfig(format!(
                "layer_start={layer_start} requires existing rootfs dir {}: {e}",
                rootfs_dir.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(OciError::Tar(format!(
                "existing rootfs path {} is not a real directory",
                rootfs_dir.display()
            )));
        }
    }

    // 4. Stream each layer directly to a staging `.blob` file, verify SHA-256 on the fly,
    //    then stream-unpack from disk (constant guest RAM; `.blob` always removed on exit).
    let mut cumulative_stats = UnpackStats::default();
    for (idx, layer) in manifest.layers[layer_start..layer_end].iter().enumerate() {
        let abs_idx = layer_start + idx;
        let digest = validate_digest_format(&layer.digest)?;
        let blob_path = format!("/v2/{}/blobs/{digest}", image_ref.repo);
        let staging_path = out_dir.join(format!(".layer-{abs_idx}.blob"));
        let (blob_file, _blob_guard) = create_staging_blob_file(&staging_path)?;

        let mut sink = HashingFileSink::new(blob_file);
        transport.get_to_writer(&blob_path, None, options.limits.max_bytes, &mut sink)?;
        let (mut blob_file, actual_hex, magic) = sink.finish()?;
        let expected_hex = &digest["sha256:".len()..];
        if actual_hex != expected_hex {
            return Err(OciError::DigestMismatch {
                artifact: format!("layer[{abs_idx}]"),
                expected: digest.to_string(),
                actual: format!("sha256:{actual_hex}"),
            });
        }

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
            || magic == [0x1f, 0x8b];

        blob_file.seek(SeekFrom::Start(0))?;
        let reader = BufReader::with_capacity(STREAM_IO_BUF_BYTES, blob_file);
        let layer_stats = if is_gzip {
            unpack_gzip_tar_reader(reader, &rootfs_dir, layer_limits)?
        } else {
            unpack_oci_tar_with_limits(reader, &rootfs_dir, layer_limits)?
        };
        cumulative_stats.merge(&layer_stats);
        // `_blob_guard` drops here, deleting `.layer-{abs_idx}.blob` before the next layer.
    }

    // 5. Prepare unpacked rootfs for `alembic-guest-shim` on the final layer.
    let meta = OciImageMeta {
        image_ref: image_ref.raw,
        manifest_sha256,
        config_digest: config_digest.to_string(),
        layer_digests: all_layer_digests,
        argv,
        env,
        working_dir,
    };
    if layer_end >= total_layers {
        prepare_guest_shim_rootfs(&rootfs_dir, &meta)?;
    }

    // 6. Write `<out_dir>/oci-meta.json`.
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

fn target_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn resolve_single_manifest(
    transport: &HttpTransport,
    repo: &str,
    raw_bytes: Vec<u8>,
    raw_sha256: String,
) -> Result<(Vec<u8>, String), OciError> {
    let val: serde_json::Value = serde_json::from_slice(&raw_bytes)?;
    if val.get("manifests").is_none() {
        return Ok((raw_bytes, raw_sha256));
    }
    let index: OciIndex = serde_json::from_value(val)?;
    let want_arch = target_oci_arch();
    let entry = index
        .manifests
        .iter()
        .find(|m| {
            m.platform
                .as_ref()
                .is_some_and(|p| p.os == "linux" && p.architecture == want_arch)
        })
        .ok_or_else(|| {
            OciError::InvalidConfig(format!("OCI image index has no linux/{want_arch} manifest"))
        })?;
    let digest = validate_digest_format(&entry.digest)?;
    let path = format!("/v2/{repo}/manifests/{digest}");
    let child_bytes = transport.get(&path, Some(ACCEPT_MANIFEST), MAX_META_BODY_BYTES)?;
    verify_sha256_digest("selected platform manifest", digest, &child_bytes)?;
    let child_sha256 = sha256_bytes(&child_bytes);
    Ok((child_bytes, child_sha256))
}

fn is_valid_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_path_env(path_val: &str) -> Result<(), OciError> {
    if path_val.is_empty() {
        return Err(OciError::InvalidConfig(
            "OCI PATH must not be empty".to_string(),
        ));
    }
    for seg in path_val.split(':') {
        if seg.is_empty() || !seg.starts_with('/') {
            return Err(OciError::InvalidConfig(format!(
                "OCI PATH entry {seg:?} must be absolute"
            )));
        }
        if Path::new(seg)
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        {
            return Err(OciError::InvalidConfig(format!(
                "OCI PATH entry {seg:?} must not contain '.' or '..'"
            )));
        }
    }
    Ok(())
}

fn sanitize_oci_env(entries: Vec<String>) -> Result<Vec<String>, OciError> {
    if entries.len() > MAX_ENV_VARS {
        return Err(OciError::InvalidConfig(format!(
            "OCI env exceeds {MAX_ENV_VARS} entries"
        )));
    }
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.len() > MAX_ENV_ENTRY_BYTES {
            return Err(OciError::InvalidConfig(
                "OCI env entry exceeds size limit".to_string(),
            ));
        }
        if entry.contains(['\0', '\r', '\n']) {
            return Err(OciError::InvalidConfig(format!(
                "OCI env entry contains control characters: {entry:?}"
            )));
        }
        let Some((key, val)) = entry.split_once('=') else {
            return Err(OciError::InvalidConfig(format!(
                "OCI env entry missing '=': {entry:?}"
            )));
        };
        if !is_valid_env_key(key) {
            return Err(OciError::InvalidConfig(format!(
                "invalid OCI env key {key:?}"
            )));
        }
        if BLOCKED_ENV_KEYS.contains(&key) {
            return Err(OciError::InvalidConfig(format!(
                "blocked dangerous OCI env key {key:?}"
            )));
        }
        if PROXY_ENV_KEYS.contains(&key) || key == "ALEMBIC_PLANNER_SOCK" {
            continue;
        }
        if key == "PATH" {
            validate_path_env(val)?;
        }
        out.push(entry);
    }
    Ok(out)
}

fn validate_oci_working_dir(wd: &str) -> Result<(), OciError> {
    if wd.is_empty()
        || !wd.starts_with('/')
        || wd.bytes().any(|b| b == 0 || b.is_ascii_control())
        || Path::new(wd)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(OciError::InvalidConfig(format!(
            "invalid OCI WorkingDir {wd:?}"
        )));
    }
    Ok(())
}

#[derive(Serialize)]
struct GuestShimOciMeta<'a> {
    argv: &'a [String],
    env: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    working_dir: Option<&'a str>,
}

fn prepare_guest_shim_rootfs(rootfs_dir: &Path, meta: &OciImageMeta) -> Result<(), OciError> {
    for rel in GUEST_MOUNTPOINTS {
        ensure_safe_dir_chain(rootfs_dir, rel)?;
    }

    let mut argv_content = String::new();
    for arg in &meta.argv {
        argv_content.push_str(arg);
        argv_content.push('\n');
    }
    let etc_alembic = ensure_safe_dir_chain(rootfs_dir, "etc/alembic")?;
    write_regular_file_no_follow(&etc_alembic.join("argv"), argv_content.as_bytes(), 0o644)?;

    let shim_meta = GuestShimOciMeta {
        argv: &meta.argv,
        env: &meta.env,
        working_dir: meta.working_dir.as_deref(),
    };
    let mut shim_json = serde_json::to_vec_pretty(&shim_meta)?;
    shim_json.push(b'\n');
    write_regular_file_no_follow(&etc_alembic.join("oci-meta.json"), &shim_json, 0o644)?;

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

struct BlobFileGuard(PathBuf);

impl Drop for BlobFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create_staging_blob_file(path: &Path) -> Result<(File, BlobFileGuard), OciError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(OciError::Tar(format!(
                    "refusing to reuse non-regular staging blob path {}",
                    path.display()
                )));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(OciError::Io(e)),
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(path)?;
    Ok((file, BlobFileGuard(path.to_path_buf())))
}

struct HashingFileSink {
    file: File,
    hasher: Sha256,
    bytes_written: u64,
    magic: [u8; 2],
    magic_len: usize,
}

impl HashingFileSink {
    fn new(file: File) -> Self {
        Self {
            file,
            hasher: Sha256::new(),
            bytes_written: 0,
            magic: [0u8; 2],
            magic_len: 0,
        }
    }

    fn finish(mut self) -> Result<(File, String, [u8; 2]), OciError> {
        self.file.flush()?;
        let hex = encode_hex(&self.hasher.finalize());
        Ok((self.file, hex, self.magic))
    }
}

impl Write for HashingFileSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write_all(buf)?;
        self.hasher.update(buf);
        self.bytes_written += buf.len() as u64;
        if self.magic_len < 2 {
            let take = (2 - self.magic_len).min(buf.len());
            self.magic[self.magic_len..self.magic_len + take].copy_from_slice(&buf[..take]);
            self.magic_len += take;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn unpack_gzip_tar_reader<R: Read>(
    reader: R,
    rootfs_dir: &Path,
    limits: TarLimits,
) -> Result<UnpackStats, OciError> {
    // Bound total decompressed bytes (including tar/PAX metadata headers) before entry parsing.
    let decompressed_cap = limits.max_bytes.saturating_mul(2).max(64 * 1024 * 1024);
    let decoder = GzDecoder::new(reader).take(decompressed_cap);
    unpack_oci_tar_with_limits(decoder, rootfs_dir, limits)
}

// --- Audited HTTP/1.1 + HTTPS Transport (`httparse` + `http` + `rustls`) ---

struct RequestTarget {
    host: String,
    port: u16,
    use_https: bool,
    path: String,
}

impl RequestTarget {
    fn authority(&self) -> String {
        let default_port = if self.use_https { 443 } else { 80 };
        if self.port == default_port {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

struct HttpTransport {
    proxy: Option<(String, u16)>,
    target_host: String,
    target_port: u16,
    use_https: bool,
    extra_ca_pem: Option<Vec<u8>>,
    timeout: Duration,
    bearer_token: Mutex<Option<String>>,
}

impl HttpTransport {
    fn from_options(image_ref: &ImageRef, options: &FetchOptions) -> Result<Self, OciError> {
        let proxy = if let Some(proxy_raw) = &options.proxy_url {
            Some(parse_proxy_url(proxy_raw)?)
        } else if options.allow_direct {
            None
        } else {
            return Err(OciError::InvalidConfig(
                "HTTP_PROXY is not set and direct registry access is disabled (fail closed)"
                    .to_string(),
            ));
        };
        Ok(Self {
            proxy,
            target_host: image_ref.registry_host.clone(),
            target_port: image_ref.registry_port,
            use_https: image_ref.use_https,
            extra_ca_pem: options.extra_ca_pem.clone(),
            timeout: options.timeout,
            bearer_token: Mutex::new(None),
        })
    }

    fn get(
        &self,
        path: &str,
        accept: Option<&str>,
        max_body_bytes: u64,
    ) -> Result<Vec<u8>, OciError> {
        let mut buf = Vec::new();
        self.get_to_writer(path, accept, max_body_bytes, &mut buf)?;
        Ok(buf)
    }

    fn get_to_writer<W: Write>(
        &self,
        path: &str,
        accept: Option<&str>,
        max_body_bytes: u64,
        sink: &mut W,
    ) -> Result<u64, OciError> {
        let initial = RequestTarget {
            host: self.target_host.clone(),
            port: self.target_port,
            use_https: self.use_https,
            path: path.to_string(),
        };
        let token = self.bearer_token.lock().ok().and_then(|g| g.clone());
        match self.get_with_redirects(initial, accept, token.as_deref(), max_body_bytes, sink) {
            Ok(written) => Ok(written),
            Err(HttpFetchErr::Challenge(www_auth)) => {
                let fetched_token = self.fetch_bearer_token(&www_auth)?;
                if let Ok(mut g) = self.bearer_token.lock() {
                    *g = Some(fetched_token.clone());
                }
                let retry = RequestTarget {
                    host: self.target_host.clone(),
                    port: self.target_port,
                    use_https: self.use_https,
                    path: path.to_string(),
                };
                self.get_with_redirects(retry, accept, Some(&fetched_token), max_body_bytes, sink)
                    .map_err(HttpFetchErr::into_oci_err)
            }
            Err(other) => Err(other.into_oci_err()),
        }
    }

    fn fetch_bearer_token(&self, www_auth: &str) -> Result<String, OciError> {
        let (realm, service, scope) = parse_bearer_challenge(www_auth)?;
        let mut target = parse_absolute_url(&realm)?;
        let mut query_parts = Vec::new();
        if let Some(svc) = service {
            query_parts.push(format!("service={}", percent_encode_query(&svc)));
        }
        if let Some(sc) = scope {
            query_parts.push(format!("scope={}", percent_encode_query(&sc)));
        }
        if !query_parts.is_empty() {
            let sep = if target.path.contains('?') { '&' } else { '?' };
            target.path.push(sep);
            target.path.push_str(&query_parts.join("&"));
        }
        let mut body = Vec::new();
        self.get_with_redirects(
            target,
            Some("application/json"),
            None,
            MAX_META_BODY_BYTES,
            &mut body,
        )
        .map_err(HttpFetchErr::into_oci_err)?;
        let val: serde_json::Value = serde_json::from_slice(&body)?;
        val.get("token")
            .or_else(|| val.get("access_token"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && !s.bytes().any(|b| b.is_ascii_control()))
            .map(ToOwned::to_owned)
            .ok_or_else(|| OciError::Http {
                status: 401,
                message: "Bearer token response missing valid token".to_string(),
            })
    }

    fn get_with_redirects<W: Write>(
        &self,
        mut target: RequestTarget,
        accept: Option<&str>,
        bearer: Option<&str>,
        max_body_bytes: u64,
        sink: &mut W,
    ) -> Result<u64, HttpFetchErr> {
        let mut auth = bearer.map(ToOwned::to_owned);
        for hop in 0..=MAX_REDIRECT_HOPS {
            let outcome = self.send_once(&target, accept, auth.as_deref(), max_body_bytes, sink)?;
            match outcome {
                SingleResp::Ok(written) => return Ok(written),
                SingleResp::Redirect(loc) => {
                    if hop == MAX_REDIRECT_HOPS {
                        return Err(HttpFetchErr::Other(OciError::Http {
                            status: 302,
                            message: format!("exceeded {MAX_REDIRECT_HOPS} redirects"),
                        }));
                    }
                    let next = resolve_redirect(&target, &loc).map_err(HttpFetchErr::Other)?;
                    if next.host != target.host || next.port != target.port {
                        auth = None;
                    }
                    target = next;
                }
                SingleResp::Unauthorized(www_auth) => {
                    return if auth.is_none()
                        && let Some(chal) = www_auth
                        && chal.to_ascii_lowercase().starts_with("bearer ")
                    {
                        Err(HttpFetchErr::Challenge(chal))
                    } else {
                        Err(HttpFetchErr::Other(OciError::Http {
                            status: 401,
                            message: "401 Unauthorized".to_string(),
                        }))
                    };
                }
            }
        }
        Err(HttpFetchErr::Other(OciError::Http {
            status: 302,
            message: "redirect loop".to_string(),
        }))
    }

    fn send_once<W: Write>(
        &self,
        target: &RequestTarget,
        accept: Option<&str>,
        bearer: Option<&str>,
        max_body_bytes: u64,
        sink: &mut W,
    ) -> Result<SingleResp, HttpFetchErr> {
        let (conn_host, conn_port, use_proxy_form) = match &self.proxy {
            Some((ph, pp)) => (ph.as_str(), *pp, true),
            None => (target.host.as_str(), target.port, false),
        };
        let mut stream = TcpStream::connect((conn_host, conn_port)).map_err(|e| {
            HttpFetchErr::Other(OciError::Http {
                status: 0,
                message: format!("connect {conn_host}:{conn_port}: {e}"),
            })
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        if target.use_https {
            if use_proxy_form {
                let connect_req = format!(
                    "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
                    target.host, target.port, target.host, target.port
                );
                stream
                    .write_all(connect_req.as_bytes())
                    .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
                stream
                    .flush()
                    .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
                let (head, _) = read_response_head(&mut stream).map_err(HttpFetchErr::Other)?;
                let parsed = parse_response_head(&head).map_err(HttpFetchErr::Other)?;
                if parsed.status != StatusCode::OK {
                    return Err(HttpFetchErr::Other(OciError::Http {
                        status: parsed.status.as_u16(),
                        message: format!("proxy CONNECT failed: {}", parsed.status_line),
                    }));
                }
            }
            let tls_cfg = build_tls_client_config(self.extra_ca_pem.as_deref())
                .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
            let server_name = ServerName::try_from(target.host.clone()).map_err(|_| {
                HttpFetchErr::Other(OciError::InvalidRef(format!(
                    "invalid TLS SNI {:?}",
                    target.host
                )))
            })?;
            let conn = ClientConnection::new(tls_cfg, server_name).map_err(|e| {
                HttpFetchErr::Other(OciError::Http {
                    status: 0,
                    message: format!("TLS init failed: {e}"),
                })
            })?;
            let mut tls_stream = StreamOwned::new(conn, stream);
            self.send_get(
                &mut tls_stream,
                target,
                accept,
                bearer,
                false,
                max_body_bytes,
                sink,
            )
        } else {
            self.send_get(
                &mut stream,
                target,
                accept,
                bearer,
                use_proxy_form,
                max_body_bytes,
                sink,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_get<S: Read + Write, W: Write>(
        &self,
        stream: &mut S,
        target: &RequestTarget,
        accept: Option<&str>,
        bearer: Option<&str>,
        absolute_form: bool,
        max_body_bytes: u64,
        sink: &mut W,
    ) -> Result<SingleResp, HttpFetchErr> {
        let authority = target.authority();
        let request_target = if absolute_form {
            format!("http://{authority}{}", target.path)
        } else {
            target.path.clone()
        };

        let mut req =
            format!("GET {request_target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
        if let Some(acc) = accept {
            req.push_str(&format!("Accept: {acc}\r\n"));
        }
        if let Some(tok) = bearer {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
        stream
            .flush()
            .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;

        read_http_response_to_writer(stream, max_body_bytes, sink)
    }
}

enum SingleResp {
    Ok(u64),
    Redirect(String),
    Unauthorized(Option<String>),
}

enum HttpFetchErr {
    Challenge(String),
    Other(OciError),
}

impl HttpFetchErr {
    fn into_oci_err(self) -> OciError {
        match self {
            Self::Challenge(_) => OciError::Http {
                status: 401,
                message: "unexpected unretried Bearer challenge".to_string(),
            },
            Self::Other(e) => e,
        }
    }
}

struct ParsedHead {
    status: StatusCode,
    status_line: String,
    content_length: Option<u64>,
    is_chunked: bool,
    location: Option<String>,
    www_authenticate: Option<String>,
}

fn parse_absolute_url(url: &str) -> Result<RequestTarget, OciError> {
    let (use_https, rest, default_port) = if let Some(after) = url.strip_prefix("https://") {
        (true, after, 443u16)
    } else if let Some(after) = url.strip_prefix("http://") {
        (false, after, 80u16)
    } else {
        return Err(OciError::InvalidRef(format!(
            "unsupported URL scheme in {url:?}"
        )));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_host_port(authority, default_port)?;
    Ok(RequestTarget {
        host,
        port,
        use_https,
        path: path.to_string(),
    })
}

fn resolve_redirect(base: &RequestTarget, location: &str) -> Result<RequestTarget, OciError> {
    if location.starts_with("http://") || location.starts_with("https://") {
        parse_absolute_url(location)
    } else if location.starts_with('/') {
        Ok(RequestTarget {
            host: base.host.clone(),
            port: base.port,
            use_https: base.use_https,
            path: location.to_string(),
        })
    } else {
        Err(OciError::Http {
            status: 302,
            message: format!("unsupported redirect Location {location:?}"),
        })
    }
}

fn parse_bearer_challenge(
    header: &str,
) -> Result<(String, Option<String>, Option<String>), OciError> {
    let rest = header.trim().get(7..).ok_or_else(|| OciError::Http {
        status: 401,
        message: "malformed Bearer WWW-Authenticate header".to_string(),
    })?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    let mut s = rest;
    while !s.is_empty() {
        s = s.trim_start_matches([',', ' ', '\t']);
        if s.is_empty() {
            break;
        }
        let Some((k, after_eq)) = s.split_once('=') else {
            break;
        };
        let key = k.trim().to_ascii_lowercase();
        let (val, remainder) = if let Some(quoted) = after_eq.strip_prefix('"') {
            let Some((inner, tail)) = quoted.split_once('"') else {
                return Err(OciError::Http {
                    status: 401,
                    message: "unterminated quote in Bearer challenge".to_string(),
                });
            };
            (inner, tail)
        } else {
            match after_eq.find(',') {
                Some(i) => (&after_eq[..i], &after_eq[i + 1..]),
                None => (after_eq, ""),
            }
        };
        match key.as_str() {
            "realm" => realm = Some(val.to_string()),
            "service" => service = Some(val.to_string()),
            "scope" => scope = Some(val.to_string()),
            _ => {}
        }
        s = remainder;
    }
    let realm = realm.ok_or_else(|| OciError::Http {
        status: 401,
        message: "Bearer challenge missing realm".to_string(),
    })?;
    Ok((realm, service, scope))
}

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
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

fn parse_response_head(head: &[u8]) -> Result<ParsedHead, OciError> {
    alembic_http1::reject_bare_lf_or_nul(head).map_err(|(_, msg)| OciError::Http {
        status: 0,
        message: msg.to_string(),
    })?;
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
    alembic_http1::validate_reason_phrase(reason).map_err(|(_, msg)| OciError::Http {
        status: status.as_u16(),
        message: msg.to_string(),
    })?;
    let status_line = format!("HTTP/1.{version} {} {reason}", status.as_u16());

    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut location: Option<String> = None;
    let mut www_authenticate: Option<String> = None;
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
        } else if h.name.eq_ignore_ascii_case("location") {
            location = Some(val.to_string());
        } else if h.name.eq_ignore_ascii_case("www-authenticate") {
            www_authenticate = Some(val.to_string());
        }
    }
    if is_chunked && content_length.is_some() {
        return Err(OciError::Http {
            status: status.as_u16(),
            message: "conflicting Content-Length and Transfer-Encoding headers".to_string(),
        });
    }
    Ok(ParsedHead {
        status,
        status_line,
        content_length,
        is_chunked,
        location,
        www_authenticate,
    })
}

fn read_http_response_to_writer<R: Read, W: Write>(
    reader: &mut R,
    max_body_bytes: u64,
    sink: &mut W,
) -> Result<SingleResp, HttpFetchErr> {
    let (head, leftover) = read_response_head(reader).map_err(HttpFetchErr::Other)?;
    let parsed = parse_response_head(&head).map_err(HttpFetchErr::Other)?;
    let status = parsed.status.as_u16();

    if matches!(status, 301 | 302 | 303 | 307 | 308)
        && let Some(loc) = parsed.location
    {
        return Ok(SingleResp::Redirect(loc));
    }
    if status == 401 {
        return Ok(SingleResp::Unauthorized(parsed.www_authenticate));
    }
    if status != 200 {
        let preview = String::from_utf8_lossy(&leftover[..leftover.len().min(256)]).into_owned();
        return Err(HttpFetchErr::Other(OciError::Http {
            status,
            message: if preview.is_empty() {
                parsed.status_line
            } else {
                format!("{}: {}", parsed.status_line, preview.trim())
            },
        }));
    }

    let mut combined = io::Cursor::new(leftover).chain(reader);
    if parsed.is_chunked {
        read_chunked_body_to_writer(&mut combined, max_body_bytes, sink)
            .map(SingleResp::Ok)
            .map_err(HttpFetchErr::Other)
    } else if let Some(cl) = parsed.content_length {
        if cl > max_body_bytes {
            return Err(HttpFetchErr::Other(OciError::Http {
                status,
                message: format!("response Content-Length {cl} exceeds limit {max_body_bytes}"),
            }));
        }
        let mut buf = vec![0u8; STREAM_IO_BUF_BYTES];
        let mut remaining = cl;
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            match combined.read(&mut buf[..want]) {
                Ok(0) => {
                    return Err(HttpFetchErr::Other(OciError::Http {
                        status,
                        message: format!(
                            "truncated HTTP response body ({} of {cl} bytes remaining)",
                            remaining
                        ),
                    }));
                }
                Ok(n) => {
                    sink.write_all(&buf[..n])
                        .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
                    remaining -= n as u64;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(HttpFetchErr::Other(OciError::Http {
                        status,
                        message: format!("truncated HTTP response body: {e}"),
                    }));
                }
            }
        }
        Ok(SingleResp::Ok(cl))
    } else {
        let mut total = 0u64;
        let mut buf = vec![0u8; STREAM_IO_BUF_BYTES];
        loop {
            match combined.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n as u64);
                    if total > max_body_bytes {
                        return Err(HttpFetchErr::Other(OciError::Http {
                            status,
                            message: format!("HTTP response body exceeds limit {max_body_bytes}"),
                        }));
                    }
                    sink.write_all(&buf[..n])
                        .map_err(|e| HttpFetchErr::Other(OciError::Io(e)))?;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(HttpFetchErr::Other(OciError::Io(e))),
            }
        }
        Ok(SingleResp::Ok(total))
    }
}

fn read_chunked_body_to_writer<R: Read, W: Write>(
    reader: &mut R,
    max_body_bytes: u64,
    sink: &mut W,
) -> Result<u64, OciError> {
    let mut total = 0u64;
    let mut buf = vec![0u8; STREAM_IO_BUF_BYTES];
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
        if total
            .checked_add(chunk_len as u64)
            .is_none_or(|n| n > max_body_bytes)
        {
            return Err(OciError::Http {
                status: 200,
                message: format!("chunked response exceeds limit {max_body_bytes}"),
            });
        }
        let mut remaining = chunk_len;
        while remaining > 0 {
            let want = remaining.min(buf.len());
            reader.read_exact(&mut buf[..want])?;
            sink.write_all(&buf[..want])?;
            remaining -= want;
        }
        total += chunk_len as u64;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if crlf != *b"\r\n" {
            return Err(OciError::Http {
                status: 200,
                message: "missing CRLF after chunk payload".to_string(),
            });
        }
    }
    Ok(total)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_oci_env_matches_guest_shim_rules() {
        for key in BLOCKED_ENV_KEYS {
            assert!(
                sanitize_oci_env(vec![format!("{key}=evil")]).is_err(),
                "expected blocked key {key} to fail"
            );
        }
        assert!(sanitize_oci_env(vec!["PATH=relative:/bin".into()]).is_err());
        assert!(sanitize_oci_env(vec!["PATH=.:/bin".into()]).is_err());
        assert!(sanitize_oci_env(vec!["PATH=/usr/../bin".into()]).is_err());
        assert!(sanitize_oci_env(vec!["PATH=".into()]).is_err());
        assert!(sanitize_oci_env(vec!["A=1".into(); MAX_ENV_VARS + 1]).is_err());
        assert!(sanitize_oci_env(vec![format!("A={}", "x".repeat(MAX_ENV_ENTRY_BYTES))]).is_err());
        let ok = sanitize_oci_env(vec![
            "PATH=/usr/local/bin:/usr/bin:/bin".into(),
            "HTTP_PROXY=http://evil.test".into(),
            "APP_ENV=prod".into(),
        ])
        .unwrap();
        assert_eq!(
            ok,
            vec!["PATH=/usr/local/bin:/usr/bin:/bin", "APP_ENV=prod"]
        );
        assert!(
            serde_json::from_str::<OciImageMeta>(
                r#"{
            "image_ref":"r","manifest_sha256":"m","config_digest":"c",
            "layer_digests":[],"argv":["sh"],"bogus":true
        }"#
            )
            .is_err()
        );
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    fn serve_blob_test_registry(
        manifest_json: Vec<u8>,
        config_json: Vec<u8>,
        config_digest: String,
        layer_bytes: Vec<u8>,
        layer_digest: String,
        chunked: bool,
    ) -> (u16, std::thread::JoinHandle<()>) {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (body, use_chunked) = if path.contains("/manifests/") {
                    (manifest_json.as_slice(), false)
                } else if path.ends_with(&config_digest) {
                    (config_json.as_slice(), false)
                } else if path.ends_with(&layer_digest) {
                    (layer_bytes.as_slice(), chunked)
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                };
                if use_chunked {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    );
                    for part in body.chunks(32 * 1024) {
                        let _ = write!(stream, "{:x}\r\n", part.len());
                        let _ = stream.write_all(part);
                        let _ = stream.write_all(b"\r\n");
                    }
                    let _ = stream.write_all(b"0\r\n\r\n");
                } else {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(body);
                }
                let _ = stream.flush();
            }
        });
        (port, handle)
    }

    #[test]
    fn streams_large_gzip_layer_content_length_and_chunked_and_cleans_blob() {
        use crate::tar::{TarEntry, TarEntryKind, write_ustar_archive};

        let payload = vec![b'Z'; 16 * 1024 * 1024];
        let tar_bytes = write_ustar_archive(&[TarEntry {
            path: "opt/big.bin".into(),
            kind: TarEntryKind::File(payload),
            mode: 0o644,
        }])
        .unwrap();
        let gz = gzip_bytes(&tar_bytes);
        let layer_digest = format!("sha256:{}", sha256_bytes(&gz));
        let config_json = br#"{"config":{"Cmd":["/bin/sh"]}}"#.to_vec();
        let config_digest = format!("sha256:{}", sha256_bytes(&config_json));
        let manifest_json = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest,
                "size": gz.len()
            }]
        }))
        .unwrap();

        for (label, chunked) in [("cl", false), ("chunked", true)] {
            let (port, handle) = serve_blob_test_registry(
                manifest_json.clone(),
                config_json.clone(),
                config_digest.clone(),
                gz.clone(),
                layer_digest.clone(),
                chunked,
            );
            let out = std::env::temp_dir()
                .join(format!("alembic-oci-stream-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&out);
            let img_ref = format!("http://127.0.0.1:{port}/repo/large:v1");
            let mut opts = FetchOptions::direct();
            opts.limits.max_bytes = 32 * 1024 * 1024;
            let res = fetch_oci_image(&img_ref, &out, &opts).unwrap();
            assert_eq!(
                fs::metadata(res.rootfs_dir.join("opt/big.bin"))
                    .unwrap()
                    .len(),
                16 * 1024 * 1024
            );
            assert!(!out.join(".layer-0.blob").exists());
            handle.join().unwrap();
            let _ = fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn tampered_digest_and_oversized_layer_abort_and_remove_blob() {
        use crate::tar::{TarEntry, TarEntryKind, write_ustar_archive};

        let tar_bytes = write_ustar_archive(&[TarEntry {
            path: "opt/evil.txt".into(),
            kind: TarEntryKind::File(vec![b'x'; 2048]),
            mode: 0o644,
        }])
        .unwrap();
        let gz = gzip_bytes(&tar_bytes);
        let real_digest = format!("sha256:{}", sha256_bytes(&gz));
        let fake_digest = format!("sha256:{}", "0".repeat(64));
        let config_json = br#"{"config":{"Cmd":["/bin/sh"]}}"#.to_vec();
        let config_digest = format!("sha256:{}", sha256_bytes(&config_json));

        // 1. Digest mismatch.
        let bad_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": fake_digest,
                "size": gz.len()
            }]
        }))
        .unwrap();
        let (port1, h1) = serve_blob_test_registry(
            bad_manifest,
            config_json.clone(),
            config_digest.clone(),
            gz.clone(),
            fake_digest,
            false,
        );
        let out1 =
            std::env::temp_dir().join(format!("alembic-oci-bad-digest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out1);
        let err = fetch_oci_image(
            &format!("http://127.0.0.1:{port1}/repo/bad:v1"),
            &out1,
            &FetchOptions::direct(),
        )
        .unwrap_err();
        assert!(
            matches!(err, OciError::DigestMismatch { .. }),
            "got {err:?}"
        );
        assert!(!out1.join("rootfs/opt/evil.txt").exists());
        assert!(!out1.join(".layer-0.blob").exists());
        h1.join().unwrap();
        let _ = fs::remove_dir_all(&out1);

        // 2. Oversized layer (> limits.max_bytes).
        let big_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": real_digest,
                "size": gz.len()
            }]
        }))
        .unwrap();
        let (port2, h2) = serve_blob_test_registry(
            big_manifest,
            config_json,
            config_digest,
            gz,
            real_digest,
            true,
        );
        let out2 =
            std::env::temp_dir().join(format!("alembic-oci-oversized-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out2);
        let mut opts = FetchOptions::direct();
        opts.limits.max_bytes = 64;
        let err2 = fetch_oci_image(
            &format!("http://127.0.0.1:{port2}/repo/big:v1"),
            &out2,
            &opts,
        )
        .unwrap_err();
        assert!(matches!(err2, OciError::Http { .. }), "got {err2:?}");
        assert!(!out2.join(".layer-0.blob").exists());
        h2.join().unwrap();
        let _ = fs::remove_dir_all(&out2);
    }
}
