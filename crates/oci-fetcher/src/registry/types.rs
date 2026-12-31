//! OCI Distribution v2 reference, manifest, config, and fetch option types.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::OciError;
use crate::registry::http::parse_host_port;
use crate::tar::TarLimits;

pub(crate) const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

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
pub(crate) struct OciPlatform {
    #[serde(default)]
    pub(crate) os: String,
    #[serde(default)]
    pub(crate) architecture: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OciIndexEntry {
    pub(crate) digest: String,
    #[serde(default)]
    pub(crate) platform: Option<OciPlatform>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OciIndex {
    pub(crate) manifests: Vec<OciIndexEntry>,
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
    pub stats: crate::tar::UnpackStats,
}
